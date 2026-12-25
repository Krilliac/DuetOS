// Deep Pass FIX-dp-win32-libs (db:s62:01, db:s62:02, db:s62:03, gm:s62:02):
// Behavioral regression tests for ole32.c MS-CFB v3 storage:
//  - db:s62:01 + gm:s62:02: Commit on an existing backing file must persist
//    updates atomically, propagate write/create errors, preserve prior file
//    contents on write failure, and retain doc->dirty on failure.
//  - db:s62:02 + gm:s62:02: Storages with >256 nodes must serialize and reload
//    every node without silently truncating at 256.
//  - db:s62:03: Streams larger than 2 MiB (>4096 512-byte sectors) must reload
//    byte-for-byte, and malformed FAT chains must fail StgOpenStorage instead
//    of returning S_OK with silently emptied streams.
#include "host_test_helper.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace host_ole32_dp
{
struct MockFd
{
    std::string path;
    size_t pos = 0;
    bool open = false;
};

static std::map<std::string, std::vector<uint8_t>> g_vfs;
static std::vector<MockFd> g_fds;
static int g_fail_write_after = -1; // >=0: fail writes once total write calls reach this
static int g_write_calls = 0;

static void ResetVfs()
{
    g_vfs.clear();
    g_fds.clear();
    g_fail_write_after = -1;
    g_write_calls = 0;
}

static unsigned int current_tid(void)
{
    return 42u;
}

static void* ole_sys_heap_alloc(unsigned long long cb)
{
    return std::malloc(static_cast<size_t>(cb ? cb : 1ULL));
}

static void ole_sys_heap_free(void* pv)
{
    std::free(pv);
}

static void* ole_sys_heap_realloc(void* pv, unsigned long long cb)
{
    return std::realloc(pv, static_cast<size_t>(cb ? cb : 1ULL));
}

static unsigned long long ole_sys_heap_size(void*)
{
    return 0ULL;
}

// Kernel-faithful SYS_FILE_CREATE: fails (-1) if the path already exists!
static long long ole_sys_file_create(const char* path)
{
    if (g_vfs.find(path) != g_vfs.end())
        return -1;
    g_vfs[path] = {};
    MockFd fd;
    fd.path = path;
    fd.pos = 0;
    fd.open = true;
    g_fds.push_back(fd);
    return static_cast<long long>(g_fds.size() - 1u);
}

static long long ole_sys_file_open(const char* path)
{
    if (g_vfs.find(path) == g_vfs.end())
        return -1;
    MockFd fd;
    fd.path = path;
    fd.pos = 0;
    fd.open = true;
    g_fds.push_back(fd);
    return static_cast<long long>(g_fds.size() - 1u);
}

static long long ole_sys_file_read(long long h, void* buf, size_t n)
{
    if (h < 0 || static_cast<size_t>(h) >= g_fds.size() || !g_fds[static_cast<size_t>(h)].open)
        return -1;
    auto& fd = g_fds[static_cast<size_t>(h)];
    const auto& data = g_vfs[fd.path];
    if (fd.pos >= data.size())
        return 0;
    const size_t avail = data.size() - fd.pos;
    const size_t take = (n < avail) ? n : avail;
    std::memcpy(buf, data.data() + fd.pos, take);
    fd.pos += take;
    return static_cast<long long>(take);
}

static long long ole_sys_file_write(long long h, const void* buf, size_t n)
{
    if (h < 0 || static_cast<size_t>(h) >= g_fds.size() || !g_fds[static_cast<size_t>(h)].open)
        return -1;
    if (g_fail_write_after >= 0 && g_write_calls >= g_fail_write_after)
        return -1;
    ++g_write_calls;
    auto& fd = g_fds[static_cast<size_t>(h)];
    auto& data = g_vfs[fd.path];
    if (fd.pos + n > data.size())
        data.resize(fd.pos + n);
    std::memcpy(data.data() + fd.pos, buf, n);
    fd.pos += n;
    return static_cast<long long>(n);
}

static void ole_sys_file_close(long long h)
{
    if (h >= 0 && static_cast<size_t>(h) < g_fds.size())
        g_fds[static_cast<size_t>(h)].open = false;
}

[[maybe_unused]] static long long ole_sys_file_truncate(long long h, long long sz)
{
    if (h < 0 || static_cast<size_t>(h) >= g_fds.size() || !g_fds[static_cast<size_t>(h)].open || sz < 0)
        return -1;
    auto& fd = g_fds[static_cast<size_t>(h)];
    g_vfs[fd.path].resize(static_cast<size_t>(sz));
    if (fd.pos > static_cast<size_t>(sz))
        fd.pos = static_cast<size_t>(sz);
    return 0;
}

[[maybe_unused]] static long long ole_sys_file_unlink(const char* path)
{
    auto it = g_vfs.find(path);
    if (it == g_vfs.end())
        return -1;
    g_vfs.erase(it);
    return 0;
}

[[maybe_unused]] static long long ole_sys_file_rename(const char* src, const char* dst)
{
    auto it = g_vfs.find(src);
    if (it == g_vfs.end())
        return -1;
    g_vfs[dst] = std::move(it->second);
    g_vfs.erase(it);
    return 0;
}

static unsigned long long sys_load_library(const char*)
{
    return 0ULL;
}

static unsigned long long sys_get_proc_address(unsigned long long, const char*)
{
    return 0ULL;
}

#define DUETOS_OLE32_HOST_TEST 1
#define DUETOS_OLE32_RANDOM_HOST_TEST 1
static long long ole_sys_random_bytes(void* buf, unsigned long long len)
{
    static unsigned char ctr = 0x33u;
    auto* p = static_cast<unsigned char*>(buf);
    for (unsigned long long i = 0; i < len; ++i)
        p[i] = static_cast<unsigned char>(ctr++);
    return static_cast<long long>(len);
}

#define __declspec(x)
#define __stdcall
#include "../../userland/libs/ole32/ole32.c"
#undef __stdcall
#undef __declspec

static void EnterWorkDirectory()
{
#ifdef DUET_PROCESS_DIRECTORY_SLOT
    std::strcpy(DUET_PROCESS_DIRECTORY_SLOT, "C:\\work");
#endif
}
} // namespace host_ole32_dp

static std::vector<host_ole32_dp::wchar_t16> ToUtf16(const char* s)
{
    std::vector<host_ole32_dp::wchar_t16> out;
    for (size_t i = 0; s[i] != '\0'; ++i)
        out.push_back(static_cast<host_ole32_dp::wchar_t16>(static_cast<unsigned char>(s[i])));
    out.push_back(0);
    return out;
}

static void TestCommitExistingFileAndErrorPropagation()
{
    using namespace host_ole32_dp;
    ResetVfs();

    auto fpath = ToUtf16("C:\\doc.ole");
    auto sname = ToUtf16("Payload");

    void* stg_raw = nullptr;
    EXPECT_EQ(StgCreateStorageEx(fpath.data(), 0x1012u, 0, 0, nullptr, nullptr, &kIID_IStorage, &stg_raw), S_OK);
    auto* stg = static_cast<OleStorageObj*>(stg_raw);

    void* stm_raw = nullptr;
    ULONG wr = 0;
    EXPECT_EQ(stg->lpVtbl->CreateStream(stg, sname.data(), 0x1012u, 0, 0, &stm_raw), S_OK);
    auto* stm = static_cast<OleStreamObj*>(stm_raw);
    EXPECT_EQ(stm->lpVtbl->Write(stm, "VERSION_1", 10, &wr), S_OK);
    EXPECT_EQ(stg->lpVtbl->Commit(stg, 0), S_OK);

    // Modify the stream and Commit again over the EXISTING backing file.
    EXPECT_EQ(stm->lpVtbl->Seek(stm, 0, 0, nullptr), S_OK);
    EXPECT_EQ(stm->lpVtbl->Write(stm, "VERSION_2", 10, &wr), S_OK);
    EXPECT_EQ(stg->lpVtbl->Commit(stg, 0), S_OK);

    // Reopen and verify VERSION_2 actually persisted (not silently lost!).
    {
        void* r_stg_raw = nullptr;
        EXPECT_EQ(StgOpenStorage(fpath.data(), nullptr, 0x10u, nullptr, 0, &r_stg_raw), S_OK);
        if (r_stg_raw)
        {
            auto* r_stg = static_cast<OleStorageObj*>(r_stg_raw);
            void* r_stm_raw = nullptr;
            EXPECT_EQ(r_stg->lpVtbl->OpenStream(r_stg, sname.data(), nullptr, 0x10u, 0, &r_stm_raw), S_OK);
            if (r_stm_raw)
            {
                char buf[16] = {};
                ULONG rd = 0;
                auto* r_stm = static_cast<OleStreamObj*>(r_stm_raw);
                EXPECT_EQ(r_stm->lpVtbl->Read(r_stm, buf, 10, &rd), S_OK);
                EXPECT_STREQ(buf, "VERSION_2");
                r_stm->lpVtbl->Release(r_stm);
            }
            r_stg->lpVtbl->Release(r_stg);
        }
    }

    // Inject a write failure during Commit of VERSION_3:
    // Commit MUST fail, prior VERSION_2 must remain intact on disk, and dirty
    // must remain set so retrying after clearing the fault persists VERSION_3.
    const auto saved_v2_bytes = g_vfs["/disk/0/doc.ole"];
    EXPECT_EQ(stm->lpVtbl->Seek(stm, 0, 0, nullptr), S_OK);
    EXPECT_EQ(stm->lpVtbl->Write(stm, "VERSION_3", 10, &wr), S_OK);
    g_write_calls = 0;
    g_fail_write_after = 0;
    EXPECT_NE(stg->lpVtbl->Commit(stg, 0), S_OK);
    EXPECT_EQ(g_vfs["/disk/0/doc.ole"], saved_v2_bytes);

    g_fail_write_after = -1;
    EXPECT_EQ(stg->lpVtbl->Commit(stg, 0), S_OK);
    stm->lpVtbl->Release(stm);
    stg->lpVtbl->Release(stg);

    {
        void* r_stg_raw = nullptr;
        EXPECT_EQ(StgOpenStorage(fpath.data(), nullptr, 0x10u, nullptr, 0, &r_stg_raw), S_OK);
        if (r_stg_raw)
        {
            auto* r_stg = static_cast<OleStorageObj*>(r_stg_raw);
            void* r_stm_raw = nullptr;
            EXPECT_EQ(r_stg->lpVtbl->OpenStream(r_stg, sname.data(), nullptr, 0x10u, 0, &r_stm_raw), S_OK);
            if (r_stm_raw)
            {
                char buf[16] = {};
                ULONG rd = 0;
                auto* r_stm = static_cast<OleStreamObj*>(r_stm_raw);
                EXPECT_EQ(r_stm->lpVtbl->Read(r_stm, buf, 10, &rd), S_OK);
                EXPECT_STREQ(buf, "VERSION_3");
                r_stm->lpVtbl->Release(r_stm);
            }
            r_stg->lpVtbl->Release(r_stg);
        }
    }
}

static void TestOver256Nodes()
{
    using namespace host_ole32_dp;
    ResetVfs();

    auto fpath = ToUtf16("C:\\many.ole");
    void* stg_raw = nullptr;
    EXPECT_EQ(StgCreateStorageEx(fpath.data(), 0x1012u, 0, 0, nullptr, nullptr, &kIID_IStorage, &stg_raw), S_OK);
    auto* stg = static_cast<OleStorageObj*>(stg_raw);

    constexpr int kCount = 270;
    for (int i = 0; i < kCount; ++i)
    {
        char nbuf[32];
        std::snprintf(nbuf, sizeof(nbuf), "S%03d", i);
        auto wname = ToUtf16(nbuf);
        void* stm_raw = nullptr;
        EXPECT_EQ(stg->lpVtbl->CreateStream(stg, wname.data(), 0x1012u, 0, 0, &stm_raw), S_OK);
        if (stm_raw)
        {
            auto* stm = static_cast<OleStreamObj*>(stm_raw);
            ULONG wr = 0;
            uint32_t v = static_cast<uint32_t>(0xA0000000u + static_cast<uint32_t>(i));
            EXPECT_EQ(stm->lpVtbl->Write(stm, &v, sizeof(v), &wr), S_OK);
            stm->lpVtbl->Release(stm);
        }
    }
    EXPECT_EQ(stg->lpVtbl->Commit(stg, 0), S_OK);
    stg->lpVtbl->Release(stg);

    void* r_stg_raw = nullptr;
    EXPECT_EQ(StgOpenStorage(fpath.data(), nullptr, 0x10u, nullptr, 0, &r_stg_raw), S_OK);
    if (r_stg_raw)
    {
        auto* r_stg = static_cast<OleStorageObj*>(r_stg_raw);
        for (int i : {0, 127, 254, 255, 256, 269})
        {
            char nbuf[32];
            std::snprintf(nbuf, sizeof(nbuf), "S%03d", i);
            auto wname = ToUtf16(nbuf);
            void* stm_raw = nullptr;
            EXPECT_EQ(r_stg->lpVtbl->OpenStream(r_stg, wname.data(), nullptr, 0x10u, 0, &stm_raw), S_OK);
            if (stm_raw)
            {
                auto* stm = static_cast<OleStreamObj*>(stm_raw);
                uint32_t v = 0;
                ULONG rd = 0;
                EXPECT_EQ(stm->lpVtbl->Read(stm, &v, sizeof(v), &rd), S_OK);
                EXPECT_EQ(rd, static_cast<ULONG>(sizeof(v)));
                EXPECT_EQ(v, static_cast<uint32_t>(0xA0000000u + static_cast<uint32_t>(i)));
                stm->lpVtbl->Release(stm);
            }
        }
        r_stg->lpVtbl->Release(r_stg);
    }
}

static void TestLargeStreamAndCorruptChainError()
{
    using namespace host_ole32_dp;
    ResetVfs();

    auto fpath = ToUtf16("C:\\big.ole");
    auto sname = ToUtf16("BigStream");

    // 2.2 MiB > 4096 sectors * 512 bytes (2 MiB old hardcoded limit).
    const size_t kBigSize = 2250u * 1024u;
    std::vector<uint8_t> payload(kBigSize);
    for (size_t i = 0; i < kBigSize; ++i)
        payload[i] = static_cast<uint8_t>((i * 131u + 7u) & 0xFFu);

    void* stg_raw = nullptr;
    EXPECT_EQ(StgCreateStorageEx(fpath.data(), 0x1012u, 0, 0, nullptr, nullptr, &kIID_IStorage, &stg_raw), S_OK);
    auto* stg = static_cast<OleStorageObj*>(stg_raw);
    void* stm_raw = nullptr;
    ULONG wr = 0;
    EXPECT_EQ(stg->lpVtbl->CreateStream(stg, sname.data(), 0x1012u, 0, 0, &stm_raw), S_OK);
    auto* stm = static_cast<OleStreamObj*>(stm_raw);
    EXPECT_EQ(stm->lpVtbl->Write(stm, payload.data(), static_cast<ULONG>(payload.size()), &wr), S_OK);
    EXPECT_EQ(wr, static_cast<ULONG>(payload.size()));
    stm->lpVtbl->Release(stm);
    EXPECT_EQ(stg->lpVtbl->Commit(stg, 0), S_OK);
    stg->lpVtbl->Release(stg);

    void* r_stg_raw = nullptr;
    EXPECT_EQ(StgOpenStorage(fpath.data(), nullptr, 0x10u, nullptr, 0, &r_stg_raw), S_OK);
    if (r_stg_raw)
    {
        auto* r_stg = static_cast<OleStorageObj*>(r_stg_raw);
        void* r_stm_raw = nullptr;
        EXPECT_EQ(r_stg->lpVtbl->OpenStream(r_stg, sname.data(), nullptr, 0x10u, 0, &r_stm_raw), S_OK);
        if (r_stm_raw)
        {
            auto* r_stm = static_cast<OleStreamObj*>(r_stm_raw);
            std::vector<uint8_t> out(kBigSize, 0u);
            ULONG rd = 0;
            EXPECT_EQ(r_stm->lpVtbl->Read(r_stm, out.data(), static_cast<ULONG>(out.size()), &rd), S_OK);
            EXPECT_EQ(rd, static_cast<ULONG>(kBigSize));
            EXPECT_EQ(std::memcmp(out.data(), payload.data(), kBigSize), 0);
            r_stm->lpVtbl->Release(r_stm);
        }
        r_stg->lpVtbl->Release(r_stg);
    }

    // Now create a small doc with a 5 KiB stream (>= 4096 so it uses regular FAT)
    // and corrupt its FAT chain into a self-loop; StgOpenStorage MUST fail!
    auto cpath = ToUtf16("C:\\corrupt.ole");
    void* c_stg_raw = nullptr;
    EXPECT_EQ(StgCreateStorageEx(cpath.data(), 0x1012u, 0, 0, nullptr, nullptr, &kIID_IStorage, &c_stg_raw), S_OK);
    auto* c_stg = static_cast<OleStorageObj*>(c_stg_raw);
    void* c_stm_raw = nullptr;
    EXPECT_EQ(c_stg->lpVtbl->CreateStream(c_stg, sname.data(), 0x1012u, 0, 0, &c_stm_raw), S_OK);
    std::vector<uint8_t> five_k(5120u, 0x42u);
    static_cast<OleStreamObj*>(c_stm_raw)->lpVtbl->Write(static_cast<OleStreamObj*>(c_stm_raw), five_k.data(),
                                                         static_cast<ULONG>(five_k.size()), &wr);
    static_cast<OleStreamObj*>(c_stm_raw)->lpVtbl->Release(static_cast<OleStreamObj*>(c_stm_raw));
    EXPECT_EQ(c_stg->lpVtbl->Commit(c_stg, 0), S_OK);
    c_stg->lpVtbl->Release(c_stg);

    // Find FAT sector index from DIFAT[0] at header offset 76, then corrupt its
    // first non-special chain entry into a self-loop (fat[s] = s).
    auto& bytes = g_vfs["/disk/0/corrupt.ole"];
    EXPECT_TRUE(bytes.size() >= 1024u);
    if (bytes.size() >= 1024u)
    {
        uint32_t fat_sec = 0;
        std::memcpy(&fat_sec, bytes.data() + 76, 4);
        size_t fat_off = (static_cast<size_t>(fat_sec) + 1u) * 512u;
        if (fat_off + 512u <= bytes.size())
        {
            // Find the directory sector and any stream sector; corrupt a regular
            // stream sector (whose FAT value is next_sec = idx + 1) into a self-loop.
            uint32_t dir_sec = 0;
            std::memcpy(&dir_sec, bytes.data() + 48, 4);
            for (uint32_t s = 0; s < 128u; ++s)
            {
                uint32_t nxt = 0;
                std::memcpy(&nxt, bytes.data() + fat_off + s * 4u, 4);
                if (s != dir_sec && nxt < 0xFFFFFFF0u)
                {
                    std::memcpy(bytes.data() + fat_off + s * 4u, &s, 4);
                    break;
                }
            }
        }
    }

    void* bad_stg_raw = nullptr;
    EXPECT_NE(StgOpenStorage(cpath.data(), nullptr, 0x10u, nullptr, 0, &bad_stg_raw), S_OK);
    if (bad_stg_raw)
        static_cast<OleStorageObj*>(bad_stg_raw)->lpVtbl->Release(static_cast<OleStorageObj*>(bad_stg_raw));
}

// CoRegisterClassObject holds its own reference on the factory until revoked.
namespace
{
struct CountingFactory
{
    host_ole32_dp::IClassFactoryLike iface;
    unsigned refs;
    bool destroyed;
    uint32_t revoke_in_qi; // cookie revoked from inside QueryInterface, 0 = none
};

CountingFactory* AsCounting(host_ole32_dp::IClassFactoryLike* p)
{
    return reinterpret_cast<CountingFactory*>(p);
}

host_ole32_dp::ULONG CountingAddRef(host_ole32_dp::IClassFactoryLike* p)
{
    return ++AsCounting(p)->refs;
}

host_ole32_dp::ULONG CountingRelease(host_ole32_dp::IClassFactoryLike* p)
{
    CountingFactory* f = AsCounting(p);
    if (--f->refs == 0)
        f->destroyed = true;
    return f->refs;
}

host_ole32_dp::HRESULT CountingQi(host_ole32_dp::IClassFactoryLike* p, const host_ole32_dp::Guid*, void** ppv)
{
    CountingFactory* f = AsCounting(p);
    if (f->revoke_in_qi != 0)
    {
        const uint32_t cookie = f->revoke_in_qi;
        f->revoke_in_qi = 0;
        EXPECT_EQ(host_ole32_dp::CoRevokeClassObject(cookie), 0u);
        EXPECT_TRUE(!f->destroyed); // the activation in flight keeps it alive
    }
    ++f->refs;
    *ppv = p;
    return 0u;
}
} // namespace

static void TestRegisteredFactoryIsReferenced()
{
    using namespace host_ole32_dp;
    static IClassFactoryVtbl vtbl = {};
    vtbl.QueryInterface = CountingQi;
    vtbl.AddRef = CountingAddRef;
    vtbl.Release = CountingRelease;
    const struct Guid clsid = {0xABCD0001u, 1u, 2u, {1, 2, 3, 4, 5, 6, 7, 8}};
    CountingFactory f = {};
    f.iface.lpVtbl = &vtbl;
    f.refs = 1;

    DWORD cookie = 0;
    EXPECT_EQ(CoRegisterClassObject(&clsid, &f, 0u, 1u, &cookie), 0u);
    EXPECT_EQ(f.refs, 2u);
    CountingRelease(&f.iface); // the registrant lets go
    EXPECT_TRUE(!f.destroyed);

    void* out = nullptr;
    EXPECT_EQ(CoGetClassObject(&clsid, 0u, nullptr, &clsid, &out), 0u);
    EXPECT_TRUE(out == &f);
    CountingRelease(&f.iface);
    EXPECT_EQ(f.refs, 1u);

    f.revoke_in_qi = cookie;
    out = nullptr;
    EXPECT_EQ(CoGetClassObject(&clsid, 0u, nullptr, &clsid, &out), 0u);
    EXPECT_TRUE(!f.destroyed);
    CountingRelease(&f.iface); // the caller's reference was the last one
    EXPECT_EQ(f.refs, 0u);
    EXPECT_TRUE(f.destroyed);
    EXPECT_NE(CoRevokeClassObject(cookie), 0u); // already revoked

    // A full table gives the reference back.
    CountingFactory g = {};
    g.iface.lpVtbl = &vtbl;
    g.refs = 1;
    std::vector<DWORD> cookies;
    DWORD c = 0;
    while (CoRegisterClassObject(&clsid, &g, 0u, 1u, &c) == 0u && cookies.size() < 64u)
        cookies.push_back(c);
    EXPECT_EQ(g.refs, 1u + cookies.size());
    for (DWORD k : cookies)
        EXPECT_EQ(CoRevokeClassObject(k), 0u);
    EXPECT_EQ(g.refs, 1u);
}

// A wide name with no byte form, or one that does not fit, is refused. Masking
// or cutting it would replace, or open, a file the caller never named.
static void TestNamesAreNotMaskedOrCut()
{
    using namespace host_ole32_dp;
    ResetVfs();
    const std::vector<uint8_t> victim = {'k', 'e', 'e', 'p'};
    g_vfs["/disk/0/A.doc"] = victim;

    auto masked = ToUtf16("C:\\A.doc");
    masked[3] = 0x0141; // & 0x7F is 'A'
    void* stg_raw = nullptr;
    EXPECT_EQ(StgCreateDocfile(masked.data(), 0x1012u, 0, &stg_raw), STG_E_INVALIDNAME);
    EXPECT_TRUE(stg_raw == nullptr);
    if (stg_raw)
        static_cast<OleStorageObj*>(stg_raw)->lpVtbl->Release(static_cast<OleStorageObj*>(stg_raw));
    EXPECT_EQ(g_vfs["/disk/0/A.doc"], victim);
    EXPECT_EQ(g_vfs.size(), 1u);

    stg_raw = nullptr;
    EXPECT_EQ(StgOpenStorage(masked.data(), nullptr, 0x10u, nullptr, 0, &stg_raw), STG_E_INVALIDNAME);
    EXPECT_TRUE(stg_raw == nullptr);

    // 255 bytes is the longest name that fits; one more used to be cut to it.
    const std::string longest = "/disk/0/" + std::string(247, 'n');
    g_vfs[longest] = victim;
    auto too_long = ToUtf16(("C:\\" + std::string(248, 'n')).c_str());
    stg_raw = nullptr;
    EXPECT_EQ(StgCreateStorageEx(too_long.data(), 0x1012u, 0, 0, nullptr, nullptr, &kIID_IStorage, &stg_raw),
              STG_E_INVALIDNAME);
    EXPECT_TRUE(stg_raw == nullptr);
    if (stg_raw)
        static_cast<OleStorageObj*>(stg_raw)->lpVtbl->Release(static_cast<OleStorageObj*>(stg_raw));
    EXPECT_EQ(g_vfs[longest], victim);
    stg_raw = nullptr;
    EXPECT_EQ(StgOpenStorage(too_long.data(), nullptr, 0x10u, nullptr, 0, &stg_raw), STG_E_INVALIDNAME);
    EXPECT_TRUE(stg_raw == nullptr);

    // Latin-1 has a byte form: U+00E4 stays 0xE4 instead of becoming 'd'.
    auto latin = ToUtf16("C:\\\xE4.doc");
    stg_raw = nullptr;
    EXPECT_EQ(StgCreateDocfile(latin.data(), 0x1012u, 0, &stg_raw), S_OK);
    if (stg_raw)
        static_cast<OleStorageObj*>(stg_raw)->lpVtbl->Release(static_cast<OleStorageObj*>(stg_raw));
    EXPECT_TRUE(g_vfs.count("/disk/0/\xE4.doc") == 1);
    EXPECT_TRUE(g_vfs.count("/disk/0/d.doc") == 0);
    stg_raw = nullptr;
    EXPECT_EQ(StgOpenStorage(latin.data(), nullptr, 0x10u, nullptr, 0, &stg_raw), S_OK);
    if (stg_raw)
        static_cast<OleStorageObj*>(stg_raw)->lpVtbl->Release(static_cast<OleStorageObj*>(stg_raw));
}

// R3-I2: a name means the file CreateFile would take, with the drive and the
// current directory of the process.
static void TestNamesMeanWhatCreateFileMeans()
{
    using namespace host_ole32_dp;
    const std::vector<uint8_t> victim = {'k', 'e', 'e', 'p'};
    const struct
    {
        const char* name;
        const char* path; // nullptr: refused with `error`
        HRESULT error;
    } kCases[] = {
        {"C:\\x.doc", "/disk/0/x.doc", 0},
        {"d:/sub/x.doc", "/disk/1/sub/x.doc", 0},
        {"x.doc", "/disk/0/work/x.doc", 0},
        {"..\\x.doc", "/disk/0/x.doc", 0},
        {"\\x.doc", "/disk/0/x.doc", 0},
        {"/disk/0/letter.doc", "/disk/0/disk/0/letter.doc", 0},
        {"\\\\?\\C:\\x.doc", "/disk/0/x.doc", 0},
        {"C:\\a*.doc", nullptr, 0x800300FCu},
        {"C:\\sub\\", nullptr, 0x800300FCu},
        {" ", nullptr, 0x800300FCu},
        {"A:\\x.doc", nullptr, 0x80030003u},
        {"\\\\server\\share\\x.doc", nullptr, 0x80030003u},
        {"NUL", nullptr, 0x80030002u},
    };
    EnterWorkDirectory();
    for (const auto& c : kCases)
    {
        ResetVfs();
        g_vfs["/disk/0/letter.doc"] = victim;
        const auto name = ToUtf16(c.name);
        for (int call = 0; call < 3; ++call)
        {
            void* stg = nullptr;
            const HRESULT hr =
                call == 0   ? StgCreateDocfile(name.data(), 0x1012u, 0, &stg)
                : call == 1 ? StgOpenStorage(name.data(), nullptr, 0x10u, nullptr, 0, &stg)
                            : StgCreateStorageEx(name.data(), 0x1012u, 0, 0, nullptr, nullptr, &kIID_IStorage, &stg);
            const bool right = hr == (c.path ? S_OK : c.error) && (stg != nullptr) == (c.path != nullptr);
            if (!right)
                std::printf("  call %d of \"%s\": 0x%08X\n", call, c.name, static_cast<unsigned>(hr));
            EXPECT_TRUE(right);
            if (stg)
                static_cast<OleStorageObj*>(stg)->lpVtbl->Release(static_cast<OleStorageObj*>(stg));
        }
        EXPECT_EQ(g_vfs["/disk/0/letter.doc"], victim);
        EXPECT_EQ(g_vfs.size(), c.path ? 2u : 1u);
        EXPECT_TRUE(c.path == nullptr || g_vfs.count(c.path) == 1);
    }
}

int main()
{
    TestNamesMeanWhatCreateFileMeans();
    TestRegisteredFactoryIsReferenced();
    TestCommitExistingFileAndErrorPropagation();
    TestOver256Nodes();
    TestLargeStreamAndCorruptChainError();
    TestNamesAreNotMaskedOrCut();
    return ::duetos_host_test::finish_main("dp_win32_ole32");
}
