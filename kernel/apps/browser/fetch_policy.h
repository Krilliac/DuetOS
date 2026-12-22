/*
 * DuetOS browser - what to do with a fetched top-level response.
 *
 * Pure decision, split out of DoFetch so host tests can reach it: browser.cpp
 * itself needs the window system, the scheduler and the network stack.
 */

#pragma once

#include "util/types.h"

namespace duetos::apps::browser
{

struct FetchBodyFacts
{
    bool download;    // Content-Type / Content-Disposition ask for a file
    bool status_ok;   // 2xx
    bool truncated;   // the body was longer than the fetch buffer
    bool undecodable; // Content-Encoding named a coding that was not undone
};

enum class FetchBodyAction : u8
{
    Render,
    Download,
    SkipDownloadStatus,      // an error page is never saved as the file
    RefuseUndecodable,       // still compressed: neither readable nor the file asked for
    RefuseTruncatedDownload, // a prefix is never saved as if it were the file
};

constexpr FetchBodyAction DecideFetchBody(const FetchBodyFacts& f)
{
    if (f.download && !f.status_ok)
        return FetchBodyAction::SkipDownloadStatus;
    if (f.undecodable)
        return FetchBodyAction::RefuseUndecodable;
    if (!f.download)
        return FetchBodyAction::Render;
    return f.truncated ? FetchBodyAction::RefuseTruncatedDownload : FetchBodyAction::Download;
}

} // namespace duetos::apps::browser
