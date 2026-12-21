#!/usr/bin/env python3
"""Contract: what kernel/apps/browser.cpp hands the Assistant (review BA-1, BA-14).

WHY
    tests/host/test_browser_page_store.cpp pins the per-tab store; these checks
    pin that the browser app still reads the page from it, so going back to one
    shared body buffer or to the URL bar's edit buffer would not stay green.
    1  BuildAssistantPageContext takes URL and source from the active tab's
       record, never from a shared body or the omnibox text.
    2  The fetch worker publishes the source under the tab it fetched for.
    3  Closing a tab and logging out drop the stored source.
    4  Save writes the active tab's source.

USAGE
    python3 tools/test/test-browser-assistant-context-contract.py
"""

from __future__ import annotations

import unittest
from pathlib import Path

SRC = (Path(__file__).resolve().parents[2] / "kernel" / "apps" / "browser.cpp").read_text(encoding="utf-8")


def body(signature: str) -> str:
    """Body of the definition (not a forward declaration) of `signature`."""
    start = SRC.index(signature + "\n{")
    brace = SRC.index("{", start)
    depth = 0
    for i in range(brace, len(SRC)):
        if SRC[i] == "{":
            depth += 1
        elif SRC[i] == "}":
            depth -= 1
            if depth == 0:
                return SRC[brace : i + 1]
    raise AssertionError("unbalanced braces after " + signature)


class BrowserAssistantContext(unittest.TestCase):
    def test_context_comes_from_the_active_tab(self) -> None:
        fn = body("AssistantPageContext BuildAssistantPageContext(AssistantLinkItem* outLinks, u32 linkCap)")
        self.assertIn("g_pages.Find(ActiveTabHandleId())", fn)
        self.assertNotIn("g_state.body", fn)
        self.assertNotIn("g_state.url", fn)

    def test_no_shared_page_body(self) -> None:
        self.assertNotIn("g_state.body", SRC)

    def test_fetch_publishes_for_its_tab(self) -> None:
        fn = body("void DoFetch(const char* url_arg)")
        self.assertIn("g_pages.SetSource(active_tab_id,", fn)

    def test_close_and_logout_drop_the_source(self) -> None:
        self.assertIn("g_pages.Drop(tab_id)", body("void DestroyTabRuntime(u32 tab_id)"))
        self.assertIn("g_pages.Clear()", body("void BrowserResetForLogout()"))

    def test_save_writes_the_active_tab(self) -> None:
        fn = body("void SaveDownload()")
        self.assertIn("g_pages.Find(ActiveTabHandleId())", fn)


if __name__ == "__main__":
    unittest.main()
