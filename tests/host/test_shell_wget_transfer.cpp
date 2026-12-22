/*
 * Hosted test for the wget body loops (rv2-wget): a download that stalls,
 * breaks or is closed short must not be saved as a file.
 *
 * CmdWget, DoHttpsFetch and the HTTP helpers are lifted from
 * kernel/shell/shell_wget.cpp; the socket, TLS records, FAT32 and console are
 * fakes driven by a script of receive results.
 */

#include "host_test_helper.h"
#include "net/stream_poll.h"
#include "util/types.h"

#include <cstdlib>
#include <cstring>
#include <deque>
#include <string>

namespace
{

constexpr duetos::i64 kTimeout = -110;

struct Step
{
    std::string data; // non-empty: bytes to deliver
    duetos::i64 rc;   // used when data is empty: 0 = closed, <0 = error
};

std::deque<Step> g_script; // exhausted: the peer stays silent
int g_timeouts = 0;
int g_exit = 0;
bool g_stop = false;
bool g_created = false;
bool g_create_fails = false;
bool g_connect_fails = false;
std::string g_file;
std::string g_console;

} // namespace

namespace duetos::net
{
struct Ipv4Address
{
    u8 octets[4];
};
constexpr u32 kSocketDomainInet = 2;
constexpr u32 kSocketTypeStream = 1;
i32 SocketAlloc(u32, u32)
{
    return 0;
}
void SocketSetTcpNodelay(u32, bool) {}
bool SocketConnect(u32, Ipv4Address, u16)
{
    return !g_connect_fails;
}
void SocketRelease(u32) {}
void SocketSetRecvTimeout(u32, u64) {}
i64 SocketSendStream(u32, const u8*, u32 len)
{
    return len;
}
bool SocketShutdown(u32, u32)
{
    return true;
}
i64 SocketRecvStream(u32, u8* out, u32 cap)
{
    if (g_script.empty())
    {
        ++g_timeouts;
        return kTimeout;
    }
    Step& s = g_script.front();
    if (s.data.empty())
    {
        const i64 rc = s.rc;
        g_script.pop_front();
        return rc;
    }
    const u32 n = s.data.size() < cap ? static_cast<u32>(s.data.size()) : cap;
    std::memcpy(out, s.data.data(), n);
    s.data.erase(0, n);
    if (s.data.empty())
        g_script.pop_front();
    return n;
}
} // namespace duetos::net

// Fake record layer: 5-byte header, the plaintext, 24 bytes standing for the GCM nonce and tag.
namespace duetos::net::tls
{
constexpr u8 kContentAlert = 21;
constexpr u8 kContentApplicationData = 23;
struct Connection
{
    const char* err = nullptr;
};
struct RecordView
{
    u8 type;
    u16 length;
};
bool TlsPeekRecord(const u8* buf, u32 len, RecordView* out)
{
    if (len < 5)
        return false;
    out->type = buf[0];
    out->length = static_cast<u16>((buf[3] << 8) | buf[4]);
    return true;
}
u32 ConnectionEncryptApp(Connection*, const u8*, u32 len, u8*, u32)
{
    return len < 1024 ? len : 0;
}
bool ConnectionDecryptApp(Connection*, const u8* rec, u32 len, u8* out, u32 cap, u32* out_len,
                          bool* peer_closed = nullptr)
{
    const u32 n = len - 5 - 24;
    if (n > cap)
        return false;
    std::memcpy(out, rec + 5, n);
    *out_len = n;
    if (rec[0] == kContentApplicationData)
        return true;
    if (peer_closed == nullptr || n != 2 || out[1] != 0)
        return false;
    *peer_closed = true;
    *out_len = 0;
    return true;
}
void ConnectionWipeSecrets(Connection*) {}
} // namespace duetos::net::tls

namespace duetos::mm
{
void* KMalloc(u64 n)
{
    return std::malloc(n);
}
void KFree(void* p)
{
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::sched
{
void SchedSleepTicks(u64) {}
} // namespace duetos::sched

namespace duetos::crypto
{
struct ScopeWipe
{
    ScopeWipe(void*, u64) {}
};
} // namespace duetos::crypto

namespace duetos::core
{
bool RandomFillKeyBytes(u8* out, u64 n)
{
    std::memset(out, 1, n);
    return true;
}
} // namespace duetos::core

namespace duetos::fs::fat32
{
struct Volume
{
};
Volume g_volume;
const Volume* Fat32Volume(u32)
{
    return &g_volume;
}
bool Fat32MkdirAtPath(const Volume*, const char*)
{
    return true;
}
i64 Fat32CreateAtPath(const Volume*, const char*, const void* data, u64 len)
{
    if (g_create_fails)
        return -1;
    g_created = true;
    g_file.assign(static_cast<const char*>(data), len);
    return static_cast<i64>(len);
}
} // namespace duetos::fs::fat32

using namespace duetos;

namespace duetos::core::shell::internal
{

void CmdWget(u32 argc, char** argv);

namespace
{

constexpr u32 kBodyCapBytes = 256 * 1024;
constexpr u16 kDefaultHttpPort = 80;
constexpr u16 kDefaultHttpsPort = 443;
constexpr u32 kSchemeHttp = 1;
constexpr u32 kSchemeHttps = 2;
constexpr u64 kShellRecvPollTicks = 10;

struct ParsedUrl
{
    u32 scheme;
    char host[128];
    u16 port;
    char path[256];
};

void ConsoleWrite(const char* s)
{
    g_console += s;
}
void ConsoleWriteChar(char c)
{
    g_console += c;
}
void ConsoleWriteln(const char* s)
{
    g_console += s;
    g_console += '\n';
}
void WriteU64Dec(u64 v)
{
    g_console += std::to_string(v);
}
bool ResolveHost(const char*, duetos::net::Ipv4Address* ip)
{
    *ip = {{10, 0, 0, 1}};
    return true;
}
bool ShellStopRequested()
{
    if (g_stop)
        g_exit = 130;
    return g_stop;
}
void ShellSetExit(i32 code)
{
    g_exit = code;
}
bool TlsHandshakeOverSocket(u32, duetos::net::tls::Connection*, u8*, u8*, const char*)
{
    return true;
}

#include "wget_xfer_url.inc"
#include "wget_xfer_http_helpers.inc"
#include "wget_xfer_mkdir.inc"
#include "wget_xfer_finish.inc"
#include "wget_xfer_https.inc"

} // namespace

#include "wget_xfer_cmd.inc"

} // namespace duetos::core::shell::internal

namespace
{

std::string Record(u8 type, const std::string& plain)
{
    const size_t len = plain.size() + 24;
    std::string r{static_cast<char>(type), 3, 3, static_cast<char>(len >> 8), static_cast<char>(len & 0xFF)};
    return r + plain + std::string(24, '\0');
}

void Run(bool https, std::deque<Step> script, bool save = true)
{
    g_script.clear();
    for (Step& s : script)
    {
        if (https && !s.data.empty() && s.data[0] != '\x15')
            s.data = Record(23, s.data);
        g_script.push_back(s);
    }
    g_timeouts = 0;
    g_exit = 0;
    g_created = false;
    g_file.clear();
    g_console.clear();
    char cmd[] = "wget";
    char http_url[] = "http://h/f";
    char https_url[] = "https://h/f";
    char dest[] = "/apps/f";
    char* argv[] = {cmd, https ? https_url : http_url, dest};
    duetos::core::shell::internal::CmdWget(save ? 3 : 2, argv);
}

bool Said(const char* text)
{
    return g_console.find(text) != std::string::npos;
}

#define EXPECT_FAILED(text)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        EXPECT_TRUE(!g_created);                                                                                       \
        EXPECT_TRUE(!Said("WGET: saved"));                                                                             \
        EXPECT_TRUE(Said(text));                                                                                       \
        EXPECT_TRUE(g_exit != 0);                                                                                      \
    } while (0)

#define EXPECT_SAVED(body)                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        EXPECT_TRUE(g_created);                                                                                        \
        EXPECT_EQ(g_file, std::string(body));                                                                          \
        EXPECT_TRUE(Said("WGET: saved"));                                                                              \
        EXPECT_EQ(g_exit, 0);                                                                                          \
    } while (0)

const std::string kWithLength = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
const std::string kNoLength = "HTTP/1.1 200 OK\r\n\r\n";
const std::string kChunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
const Step kClose{"", 0};

std::deque<Step> InPieces(const std::string& head, u32 body)
{
    std::deque<Step> script{{head, 0}};
    for (u32 n; body != 0; body -= n)
    {
        n = body < 10000 ? body : 10000;
        script.push_back({std::string(n, 'a'), 0});
    }
    return script;
}

void TestTransfers(bool https)
{
    // Silence past the idle limit.
    Run(https, {{kWithLength + "01234", 0}});
    EXPECT_FAILED("WGET: TRANSFER STALLED, NOTHING SAVED");
    Run(https, {{kNoLength + "01234", 0}});
    EXPECT_FAILED("WGET: TRANSFER STALLED, NOTHING SAVED");
    Run(https, {});
    EXPECT_FAILED("WGET: TRANSFER STALLED, NOTHING SAVED");

    // A receive error other than the poll timeout.
    Run(https, {{kNoLength + "01234", 0}, {"", -107}});
    EXPECT_FAILED("WGET: TRANSFER FAILED, NOTHING SAVED");

    // Orderly close before the body is all here.
    Run(https, {{kWithLength + "01234", 0}, kClose});
    EXPECT_FAILED("WGET: TRANSFER INCOMPLETE, NOTHING SAVED");
    Run(https, {{kChunked + "5\r\n01234\r\n", 0}, kClose});
    EXPECT_FAILED("WGET: TRANSFER INCOMPLETE, NOTHING SAVED");
    Run(https, {{"HTTP/1.1 200 OK\r\nContent-Le", 0}, kClose});
    EXPECT_FAILED("WGET: TRANSFER INCOMPLETE, NOTHING SAVED");

    // Everything announced is here and the server keeps the connection: done at once.
    Run(https, {{kWithLength + "01234", 0}, {"", kTimeout}, {"56789", 0}});
    EXPECT_SAVED("0123456789");
    EXPECT_EQ(g_timeouts, 0);
    Run(https, {{kChunked + "5\r\n01234\r\n", 0}, {"0\r\n\r\n", 0}});
    EXPECT_SAVED("01234");
    EXPECT_EQ(g_timeouts, 0);
    Run(https, {{"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", 0}});
    EXPECT_SAVED("");
    EXPECT_EQ(g_timeouts, 0);
    // Bytes past the announced length are not part of the body.
    Run(https, {{kWithLength + "0123456789extra", 0}, kClose});
    EXPECT_SAVED("0123456789");

    // No length: the close ends the body.
    Run(https, {{kNoLength + "01234", 0}, kClose});
    EXPECT_SAVED("01234");

    // A response of exactly the limit fits; one byte more does not, and what
    // came of it is not a file. The console shows its start all the same.
    const std::string fits = "HTTP/1.1 200 OK\r\nContent-Length: 262101\r\n\r\n";
    EXPECT_EQ(fits.size() + 262101, 262144u);
    Run(https, InPieces(fits, 262101));
    EXPECT_SAVED(std::string(262101, 'a'));
    for (const char* head : {"HTTP/1.1 200 OK\r\nContent-Length: 262102\r\n\r\n",
                             "HTTP/1.1 200 OK\r\nContent-Length: 400000\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n"})
    {
        Run(https, InPieces(head, 400000));
        EXPECT_FAILED("WGET: LARGER THAN 256 KIB, NOTHING SAVED");
        EXPECT_TRUE(!Said("decrypt failed"));
    }
    Run(https, InPieces("HTTP/1.1 200 OK\r\nContent-Length: 400000\r\n\r\n", 400000), false);
    EXPECT_TRUE(Said("aaaaaaaa"));
    EXPECT_TRUE(!g_created);
    EXPECT_TRUE(Said("WGET: LARGER THAN 256 KIB, ONLY THE START IS SHOWN"));
    EXPECT_TRUE(!Said("pass a dest path")); // which would be refused
    EXPECT_TRUE(g_exit != 0);
    Run(https, InPieces("HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n", 9000), false);
    EXPECT_TRUE(Said("pass a dest path"));
    EXPECT_EQ(g_exit, 0);

    // A redirect is shown, never saved, whatever its body looks like.
    for (const char* rest : {"Content-Length: 0\r\n\r\n", "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                             "Transfer-Encoding: chunked\r\n\r\n5\r\n01", "Content-Length: 10\r\n\r\n01"})
    {
        Run(https, {{std::string("HTTP/1.1 301 Moved\r\nLocation: http://h2/f\r\n") + rest, 0}, kClose});
        EXPECT_FAILED("http://h2/f");
        EXPECT_TRUE(!Said("chunked decode failed"));
    }

    // An empty chunked body is a body.
    Run(https, {{kChunked + "0\r\n\r\n", 0}, kClose});
    EXPECT_SAVED("");

    // Framing that this client cannot read says nothing about where the body ends.
    for (const char* framing :
         {"Content-Length: 10, 10", "Content-Length: ten", "Content-Length:", "Content-Length: 5\r\nContent-Length: 10",
          "Content-Length: 000000000000000000000000000000000010", "Transfer-Encoding: gzip, chunked",
          "Transfer-Encoding: chunkedx"})
    {
        Run(https, {{std::string("HTTP/1.1 200 OK\r\n") + framing + "\r\n\r\n5\r\n01", 0}, kClose});
        EXPECT_FAILED("WGET: UNKNOWN BODY LENGTH, NOTHING SAVED");
    }

    // Neither an error page nor something that is no HTTP response is the file.
    Run(https, {{"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\noops", 0}});
    EXPECT_FAILED("WGET: SERVER REFUSED, NOTHING SAVED");
    Run(https, {{"220 mail ready\r\n\r\n01234", 0}, kClose});
    EXPECT_FAILED("WGET: malformed response");

    // The disk is full, the server cannot be reached, the URL is no URL.
    g_create_fails = true;
    Run(https, {{kWithLength + "0123456789", 0}});
    g_create_fails = false;
    EXPECT_FAILED("WGET: CREATE FAIL");
    g_connect_fails = true;
    Run(https, {});
    g_connect_fails = false;
    EXPECT_FAILED("connect failed");

    // Ctrl+C: nothing saved, the interrupt's own exit code.
    g_stop = true;
    Run(https, {{kNoLength + "01234", 0}});
    g_stop = false;
    EXPECT_TRUE(!g_created);
    EXPECT_EQ(g_exit, 130);
    EXPECT_TRUE(!Said("NOTHING SAVED"));
}

void TestTlsEnds()
{
    Run(true, {{kNoLength + "01234", 0}, {std::string("\x15\x03\x03\x00\x1a\x01\x00", 7) + std::string(24, '\0'), 0}});
    EXPECT_SAVED("01234");
    // A fatal alert is not an end of the body.
    Run(true, {{kNoLength + "01234", 0}, {std::string("\x15\x03\x03\x00\x1a\x02\x28", 7) + std::string(24, '\0'), 0}});
    EXPECT_FAILED("WGET: TRANSFER FAILED, NOTHING SAVED");
    // A forged record close to the limit cannot pass for the limit: its length is not authenticated.
    std::deque<Step> forged = InPieces("HTTP/1.1 200 OK\r\nContent-Length: 250000\r\n\r\n", 246000);
    forged.push_back({std::string("\x15\x03\x03\x40\x18", 5) + std::string(16408, 'x'), 0});
    Run(true, forged);
    EXPECT_FAILED("WGET: TRANSFER FAILED, NOTHING SAVED");
    // TCP closed inside a record.
    Run(true, {{kNoLength + "01234", 0}, {"\x15\x03\x03", 0}, kClose});
    EXPECT_FAILED("WGET: TRANSFER INCOMPLETE, NOTHING SAVED");
}

} // namespace

int main()
{
    TestTransfers(false);
    TestTransfers(true);
    TestTlsEnds();
    return duetos_host_test::finish_main("shell_wget_transfer");
}
