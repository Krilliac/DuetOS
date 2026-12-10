#pragma once

#include "crypto/wipe.h"
#include "security/persistence.h"
#include "util/types.h"

/*
 * DuetOS browser — Assistant dock backend (Phase 2b / Phase 3).
 *
 * Supports two backends:
 *   1. LocalHeuristic (`assistant_heuristic.cpp`): deterministic offline intent
 *      set (`help`, `open <url>`, `status`/`arm?`, catch-all fallback).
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

// Write a reply for `userMsg` into `out` (NUL-terminated, length < cap). Returns
// true if a reply was produced (always true for the LocalHeuristic — it has a
// catch-all fallback). A leading "navigate:<url>" reply is an intent the dock
// host acts on (it performs the navigation); all other replies are display text.
bool AssistantRespond(const char* userMsg, char* out, duetos::u32 cap);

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
