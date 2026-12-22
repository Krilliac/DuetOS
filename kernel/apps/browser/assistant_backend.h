#pragma once

#include "crypto/wipe.h"
#include "security/persistence.h"
#include "util/types.h"

/*
 * DuetOS browser — Assistant dock backend & interactive session model.
 *
 * Supports two backends:
 *   1. LocalHeuristic (`assistant_heuristic.cpp`): fast, deterministic, grounded
 *      on-device assistant — current-page summarization (title, headings, plain
 *      text excerpt, word/link counts), link extraction, HTTP/TLS/DNS failure
 *      diagnostics, inline 64-bit integer/fixed-point math & bitwise evaluation,
 *      hex/bin/oct/dec base & IEC byte/unit conversions, accurate DuetOS
 *      shortcut & shell-command help, and smart URL/search navigation intents.
 *      Never fabricates internet answers; clearly reports on-device mode.
 *      What leaves the machine when a remote model is configured is the question
 *      only; a line starting `@page ` also sends the page's title, address
 *      (without userinfo, query or fragment) and an excerpt.
 *   2. RemoteLlm (`assistant_remote.cpp`): reads its API key and HTTPS endpoint
 *      from DuetOS's sealed `DuetSecretsFile` envelope (`security/persistence.h`),
 *      holds the live key in an RAII-wiped `AssistantApiKeyBuffer` scrubbed via
 *      `duetos::crypto::VolatileZero` on teardown, and formats bounded HTTPS
 *      JSON requests over the browser's TLS client (falling back cleanly to
 *      LocalHeuristic whenever unconfigured or offline).
 */

namespace duetos::apps::browser
{

inline constexpr duetos::u32 kAssistantApiKeyMax = 128;
inline constexpr duetos::u32 kAssistantEndpointMax = 256;
inline constexpr duetos::u32 kAssistantModelMax = 64;
inline constexpr duetos::u32 kAssistantJsonReqCap = 2048;
inline constexpr duetos::u32 kAssistantHttpsReqCap = 3072;

inline constexpr duetos::u32 kAssistantInputMax = 192;
inline constexpr duetos::u32 kAssistantMsgTextCap = 640;
inline constexpr duetos::u32 kAssistantMaxMessages = 10;
inline constexpr duetos::u32 kAssistantHistoryCap = 8;
inline constexpr duetos::u32 kAssistantMaxVisualLines = 144;
// `BuildVisualLines` firstLine value that selects the newest lines.
inline constexpr duetos::u32 kAssistantLinesTail = 0xFFFFFFFFu;
inline constexpr duetos::u32 kAssistantMaxPageLinks = 16;

// Logical keycodes matching `drivers/input/ps2kbd.h` (verified via static_assert
// in `assistant_paint.cpp`) so `assistant_backend.h` stays arch-neutral for host tests.
inline constexpr duetos::u16 kAssistKeyArrowUp = 0x100u;
inline constexpr duetos::u16 kAssistKeyArrowDown = 0x101u;
inline constexpr duetos::u16 kAssistKeyArrowLeft = 0x102u;
inline constexpr duetos::u16 kAssistKeyArrowRight = 0x103u;
inline constexpr duetos::u16 kAssistKeyHome = 0x104u;
inline constexpr duetos::u16 kAssistKeyEnd = 0x105u;
inline constexpr duetos::u16 kAssistKeyPageUp = 0x106u;
inline constexpr duetos::u16 kAssistKeyPageDown = 0x107u;
inline constexpr duetos::u16 kAssistKeyDelete = 0x109u;

// Plaintext secret record sealed inside a `DuetSecretsFile` envelope.
struct AssistantSecretRecord
{
    char apiKey[kAssistantApiKeyMax] = {};
    char endpointUrl[kAssistantEndpointMax] = {};
    char model[kAssistantModelMax] = {};
    duetos::u32 apiKeyLen = 0;
};

// Runtime secret buffer scrubbed via `duetos::crypto::VolatileZero` on Clear()
// and destruction so API keys never linger in freed/stack memory.
struct AssistantApiKeyBuffer
{
    char key[kAssistantApiKeyMax] = {};
    duetos::u32 len = 0;
    bool loaded = false;

    void Clear()
    {
        duetos::crypto::VolatileZero(key, sizeof(key));
        len = 0;
        loaded = false;
    }

    ~AssistantApiKeyBuffer() { Clear(); }
};

struct RemoteLlmRequest
{
    const char* url = nullptr;
    const char* apiKey = nullptr;
    duetos::u32 apiKeyLen = 0;
    const char* bodyJson = nullptr;
    duetos::u32 bodyLen = 0;
};

using RemoteLlmTransport = bool (*)(const RemoteLlmRequest& req, char* respBuf, duetos::u32 respCap,
                                    duetos::u32* respLen, duetos::u32* httpStatus, void* ctx);

// Read-only link entry from the active tab's rendered link table.
struct AssistantLinkItem
{
    const char* label = nullptr;
    const char* href = nullptr;
};

// Grounded snapshot of the active browser tab handed to `AssistantRespondWithContext`.
struct AssistantPageContext
{
    const char* url = nullptr;
    const char* title = nullptr;
    const char* html = nullptr;
    duetos::u32 htmlLen = 0;
    const char* status = nullptr;
    duetos::u32 statusCode = 0;
    const AssistantLinkItem* links = nullptr;
    duetos::u32 linkCount = 0;
    duetos::u32 linkItemsCount = 0;
    bool onStartPage = true;
    bool fetchInFlight = false;
    bool lastFetchFailed = false;
    bool renderReady = false;
    bool truncated = false;
    duetos::u32 truncatedKib = 0; // download limit that cut the page; 0 = unknown
    bool isHttps = false;
    bool privArmed = false;
    bool remoteConfigured = false;
};

// Write a reply for `userMsg` into `out` (NUL-terminated, length < cap). Returns
// true if a reply was produced (always true for the LocalHeuristic — it has a
// catch-all fallback). A leading "navigate:<url>" reply is an intent the dock
// host acts on (it performs the navigation); all other replies are display text.
bool AssistantRespond(const char* userMsg, char* out, duetos::u32 cap);

// Context-aware on-device response engine: summarizes the active page's HTML/text,
// extracts headings and links, diagnoses fetch/TLS/HTTP failures, evaluates
// inline integer/fixed-point math + base/unit conversions, answers real DuetOS
// shortcuts & shell commands, and emits `navigate:<url>` for open/search intents.
bool AssistantRespondWithContext(const char* userMsg, const AssistantPageContext& ctx, char* out, duetos::u32 cap);

// True if `userMsg` should always execute locally (navigation, clear, page
// commands, shortcuts, or exact math/base/unit conversion) even when RemoteLlm
// is configured. Never true for an "@page " line.
bool AssistantIsDeterministicLocalIntent(const char* userMsg);

// Build the RemoteLlm prompt: the question, and the page block only when
// `userMsg` starts "@page " and a loaded web page is showing.
void AssistantBuildRemotePromptWithContext(const char* userMsg, const AssistantPageContext& ctx, char* outPrompt,
                                           duetos::u32 cap);

// Context-adaptive quick-action chip labels & queries (`chipIndex` in [0, 4)).
const char* AssistantChipLabel(duetos::u32 chipIndex, const AssistantPageContext& ctx);
const char* AssistantChipQuery(duetos::u32 chipIndex, const AssistantPageContext& ctx);

// ---------------------------------------------------------------------------
// Interactive Assistant conversation log, prompt history & word-wrap layout.
// ---------------------------------------------------------------------------

enum class AssistantMsgRole : duetos::u8
{
    AssistantLocal = 0,
    User = 1,
    AssistantRemote = 2,
};

struct AssistantMessage
{
    AssistantMsgRole role = AssistantMsgRole::AssistantLocal;
    char text[kAssistantMsgTextCap] = {};
    duetos::u32 len = 0;
};

// Compact 8-byte wrapped line descriptor pointing into `session.messages[msgIndex].text`.
struct AssistantVisualLine
{
    duetos::u8 msgIndex = 0;
    AssistantMsgRole role = AssistantMsgRole::AssistantLocal;
    duetos::u8 isHeader = 0; // 1 = role header row, 0 = body text slice, 2 = inter-bubble spacer
    duetos::u8 isLastInBubble = 0;
    duetos::u16 startOff = 0;
    duetos::u16 len = 0;
};

enum class AssistantSubmitKind : duetos::u8
{
    NoOp = 0,           // empty input or busy
    HandledLocal = 1,   // reply appended to transcript synchronously
    Navigate = 2,       // `outNavUrl` populated for browser navigation
    DispatchRemote = 3, // `outRemotePrompt` populated for async RemoteLlm worker
};

struct AssistantSession
{
    AssistantMessage messages[kAssistantMaxMessages] = {};
    duetos::u32 messageCount = 0;

    char input[kAssistantInputMax] = {};
    duetos::u32 inputLen = 0;
    duetos::u32 caretPos = 0;

    char history[kAssistantHistoryCap][kAssistantInputMax] = {};
    duetos::u32 historyCount = 0;
    duetos::u32 historyCursor = 0; // == historyCount when editing live draft
    char draft[kAssistantInputMax] = {};

    duetos::u32 scrollLine = 0;
    duetos::u32 cachedTotalLines = 0;
    duetos::u32 cachedVisibleLines = 0;
    bool autoScrollBottom = true;
    bool inFlight = false;

    // While a remote request is in flight: the on-device answer to it, computed
    // from the context at submit time and shown if the remote model fails. Holds
    // page text, so Reset/Scrub wipe it.
    char remoteFallback[kAssistantMsgTextCap] = {};

    void EnsureWelcome();
    void ResetConversation();
    void Scrub();

    void SetInput(const char* s);
    void ClearInput();
    bool InsertChar(char c);
    bool Backspace();
    bool DeleteForward();
    bool FeedChar(char c);
    bool FeedKey(duetos::u16 keycode);
    bool HistoryPrev();
    bool HistoryNext();

    void AppendMessage(AssistantMsgRole role, const char* text);
    void CommitRemoteReply(const char* replyText, bool fromRemote);

    // Word-wrap all messages for `maxCols` code points per line and return the
    // total line count. `outLines` (may be null) receives up to `maxLines` lines
    // starting at `firstLine`; the default keeps the newest ones.
    duetos::u32 BuildVisualLines(duetos::u32 maxCols, AssistantVisualLine* outLines, duetos::u32 maxLines,
                                 duetos::u32 firstLine = kAssistantLinesTail) const;
    duetos::u32 ClampScroll(duetos::u32 totalLines, duetos::u32 visibleLines);
    void ScrollByLines(duetos::i32 deltaLines);

    AssistantSubmitKind SubmitPrompt(const char* prompt, const AssistantPageContext& ctx, char* outNavUrl,
                                     duetos::u32 navCap, char* outRemotePrompt, duetos::u32 remoteCap);
    AssistantSubmitKind SubmitCurrentInput(const AssistantPageContext& ctx, char* outNavUrl, duetos::u32 navCap,
                                           char* outRemotePrompt, duetos::u32 remoteCap);
};

// Seal / unseal an AssistantSecretRecord using DuetOS's AEAD-authenticated
// `DuetSecretsFile` envelope (`security/persistence.h`). Enforces HTTPS-only
// endpoints and header-safe (CR/LF/NUL-free) API keys.
bool AssistantSealApiKey(const AssistantSecretRecord& rec, const char* passphrase, duetos::u32 passLen,
                         const duetos::security::PersistenceParams& params, duetos::u8* outEnvelope, duetos::u32 outCap,
                         duetos::u32* outLen);
bool AssistantUnsealApiKey(const duetos::u8* envelope, duetos::u32 envLen, const char* passphrase, duetos::u32 passLen,
                           AssistantApiKeyBuffer* outKey, char* outEndpoint, duetos::u32 endpointCap, char* outModel,
                           duetos::u32 modelCap);

// Bounded JSON request builder, HTTPS/1.1 POST serializer (with auth header
// injection checks), HTTP response parser, and JSON reply text extractor.
bool AssistantBuildLlmRequestJson(const char* model, const char* userMsg, char* outJson, duetos::u32 outCap,
                                  duetos::u32* outLen);
bool AssistantBuildHttpsPostRequest(const char* host, const char* path, const char* apiKey, const char* bodyJson,
                                    duetos::u32 bodyLen, char* outReq, duetos::u32 outCap, duetos::u32* outLen);
bool AssistantParseHttpsResponse(const char* rawResp, duetos::u32 rawLen, duetos::u32* outStatus, const char** outBody,
                                 duetos::u32* outBodyLen);

// Where the reply received so far ends. A length that cannot be read, or a
// second one that differs, is never reached.
enum class AssistantReplyEnd : duetos::u8
{
    NotYet,   // more must come: headers, Content-Length or the last chunk
    AtClose,  // no length given: whole once the peer closes in order
    Complete, // everything announced has arrived
};
AssistantReplyEnd AssistantHttpReplyEnd(const char* rawResp, duetos::u32 rawLen);
bool AssistantExtractLlmReplyText(const char* jsonResp, duetos::u32 jsonLen, char* outReply, duetos::u32 outCap);

// Configure / teardown / query the live RemoteLlm backend. Teardown wipes the
// in-memory API key via `duetos::crypto::VolatileZero`.
bool AssistantRemoteConfigure(const AssistantSecretRecord& rec, RemoteLlmTransport transport, void* ctx);
bool AssistantRemoteConfigureFromSealed(const duetos::u8* envelope, duetos::u32 envLen, const char* passphrase,
                                        duetos::u32 passLen, RemoteLlmTransport transport, void* ctx);
void AssistantRemoteTeardown();
bool AssistantRemoteIsConfigured();
bool AssistantRemoteQuery(const char* userMsg, char* out, duetos::u32 cap);

void AssistantHeuristicSelfTest();

} // namespace duetos::apps::browser
