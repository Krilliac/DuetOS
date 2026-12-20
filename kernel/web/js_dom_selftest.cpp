#include "web/js_dom.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/html.h"

/*
 * DuetOS — kernel/web: JS ⇄ DOM bindings boot self-test.
 *
 * Parses a small HTML document, runs a battery of scripts through
 * JsRunOnDocument, and asserts the JS↔DOM effects TWO ways: against the
 * captured console buffer, and by an independent re-walk of the live DOM
 * (proving a mutation actually landed in the Node tree, not just in a JS
 * copy). Emits one structural sentinel on success:
 *     [js-dom-selftest] PASS (N/N)
 * On any failure fires KBP_PROBE_V(kBootSelftestFail, idx) and emits a
 * FAIL line naming the failing check.
 */

namespace duetos::web
{

using namespace duetos::core;

namespace
{

// DOM arena for the self-test document + script mutations.
alignas(16) u8 g_selftestDomArena[256 * 1024];

// Second DOM arena for the retained-context cases (their own small pages,
// kept separate from the main battery's document so a re-walk is clean).
alignas(16) u8 g_selftestDomArena2[64 * 1024];

void WriteDec(u32 v, char* out)
{
    char tmp[12];
    u32 t = 0;
    if (v == 0)
        tmp[t++] = '0';
    while (v)
    {
        tmp[t++] = char('0' + (v % 10));
        v /= 10;
    }
    u32 o = 0;
    while (t)
        out[o++] = tmp[--t];
    out[o] = '\0';
}

// Run `script` against `doc`, compare the captured console buffer to
// `wantConsole` (when non-null).
bool RunExpectConsole(Document* doc, Arena& dom, const char* script, const char* wantConsole)
{
    char console[512];
    JsDomResult r = JsRunOnDocument(doc, script, u32(duetos::core::StrLen(script)), dom, console, sizeof(console));
    if (!r.status)
        return false;
    if (wantConsole && !duetos::core::StrEqual(console, wantConsole))
        return false;
    return true;
}

// Re-walk for the independent DOM assertions: find an element by id
// using only the public Node API (mirrors what the binding does, but
// keeps the self-test from depending on js_dom.cpp internals).
Node* FindElementById(Node* n, const char* id)
{
    for (Node* c = n->firstChild; c; c = c->nextSibling)
    {
        if (c->kind == NodeKind::Element)
        {
            const char* cid = c->GetAttr("id");
            if (cid && duetos::core::StrEqual(cid, id))
                return c;
        }
        Node* hit = FindElementById(c, id);
        if (hit)
            return hit;
    }
    return nullptr;
}

} // namespace

void JsDomSelfTest()
{
    int total = 0;
    int failIdx = -1;
    auto run = [&](bool ok)
    {
        if (failIdx < 0 && !ok)
            failIdx = total;
        ++total;
    };

    Arena dom(g_selftestDomArena, sizeof(g_selftestDomArena));
    const char* html = "<html><body>"
                       "<h1 id='title'>Hello</h1>"
                       "<p class='lead'>First</p>"
                       "<p>Second</p>"
                       "<div id='box'></div>"
                       "<ul id='list'>"
                       "<li class='item'>A</li>"
                       "<li class='item active'>B</li>"
                       "<li>C</li>"
                       "</ul>"
                       "</body></html>";
    Document* doc = ParseHtml(html, u32(duetos::core::StrLen(html)), dom);

    // 0. read textContent via getElementById.
    run(RunExpectConsole(doc, dom, "console.log(document.getElementById('title').textContent);", "Hello\n"));

    // 1. setAttribute then read it back via getAttribute.
    run(RunExpectConsole(doc, dom,
                         "var t=document.getElementById('title');"
                         "t.setAttribute('data-x','42');"
                         "console.log(t.getAttribute('data-x'));",
                         "42\n"));

    // 2. set textContent, verify via re-read AND a fresh DOM walk below.
    run(RunExpectConsole(doc, dom,
                         "var t=document.getElementById('title');"
                         "t.textContent='Changed';"
                         "console.log(t.textContent);",
                         "Changed\n"));

    // Re-walk the DOM independently of JS to prove the mutation landed.
    {
        Node* title = FindElementById(doc, "title");
        char buf[64];
        u32 n = title ? web::CollectText(title, buf, sizeof(buf)) : 0;
        run(title && n == 7 && duetos::core::StrEqual(buf, "Changed"));
    }

    // 3. createElement + appendChild grows childNodes; check tagName.
    run(RunExpectConsole(doc, dom,
                         "var box=document.getElementById('box');"
                         "var before=box.childNodes.length;"
                         "var span=document.createElement('span');"
                         "box.appendChild(span);"
                         "console.log(before + ',' + box.childNodes.length + ',' + box.children[0].tagName);",
                         "0,1,SPAN\n"));

    // Confirm via DOM walk that #box now has an element child <span>.
    {
        Node* box = FindElementById(doc, "box");
        Node* child = box ? box->firstChild : nullptr;
        run(child && child->kind == NodeKind::Element && duetos::core::StrEqual(child->tag, "span"));
    }

    // 4. getElementsByTagName('p').length.
    run(RunExpectConsole(doc, dom, "console.log(document.getElementsByTagName('p').length);", "2\n"));

    // 5. querySelector lite: #id, .class, tag.
    run(RunExpectConsole(doc, dom,
                         "console.log(document.querySelector('#box').tagName + ',' +"
                         " document.querySelector('.lead').textContent + ',' +"
                         " document.querySelector('h1').id);",
                         "DIV,First,title\n"));

    // 6. console.log of a DOM value (element id reflects to string).
    run(RunExpectConsole(doc, dom,
                         "var p=document.getElementsByTagName('p')[0];"
                         "p.id='lead-p';"
                         "console.log(document.getElementById('lead-p').className);",
                         "lead\n"));

    // 7. id/className setter reflects into the attribute (host set hook).
    run(RunExpectConsole(doc, dom,
                         "var box=document.getElementById('box');"
                         "box.className='panel';"
                         "console.log(box.getAttribute('class'));",
                         "panel\n"));

    // 8. removeAttribute / hasAttribute round-trip.
    run(RunExpectConsole(doc, dom,
                         "var t=document.getElementById('title');"
                         "t.setAttribute('hidden','1');"
                         "var had=t.hasAttribute('hidden');"
                         "t.removeAttribute('hidden');"
                         "console.log(had + ',' + t.hasAttribute('hidden'));",
                         "true,false\n"));

    // 9. innerHTML get serializes children.
    run(RunExpectConsole(doc, dom,
                         "var box=document.getElementById('box');"
                         "console.log(box.innerHTML.indexOf('<span') >= 0);",
                         "true\n"));

    // 10. innerHTML SET (parse-and-replace): assigning markup parses it
    // into a fragment and swaps in the new children. Assert via JS that
    // the element now has exactly 2 element children with the parsed tag
    // names, and that reading innerHTML back reflects the new subtree.
    run(RunExpectConsole(doc, dom,
                         "var box=document.getElementById('box');"
                         "box.innerHTML='<b>hi</b><i>x</i>';"
                         "console.log(box.children.length + ',' +"
                         " box.children[0].tagName + ',' + box.children[1].tagName + ',' +"
                         " (box.innerHTML.indexOf('<b>') >= 0) + ',' +"
                         " (box.innerHTML.indexOf('<i>') >= 0));",
                         "2,B,I,true,true\n"));

    // Independent DOM walk: #box's children are now <b>hi</b><i>x</i>,
    // proving the parse-and-replace landed in the live Node tree (not
    // just a JS-side view), and that the old <span> child is gone.
    {
        Node* box = FindElementById(doc, "box");
        Node* first = box ? box->firstChild : nullptr;
        Node* second = first ? first->nextSibling : nullptr;
        char fbuf[8];
        char sbuf[8];
        u32 fn = first ? web::CollectText(first, fbuf, sizeof(fbuf)) : 0;
        u32 sn = second ? web::CollectText(second, sbuf, sizeof(sbuf)) : 0;
        run(first && first->kind == NodeKind::Element && duetos::core::StrEqual(first->tag, "b") && second &&
            second->kind == NodeKind::Element && duetos::core::StrEqual(second->tag, "i") &&
            second->nextSibling == nullptr && fn == 2 && duetos::core::StrEqual(fbuf, "hi") && sn == 1 &&
            duetos::core::StrEqual(sbuf, "x"));
    }

    // 11. innerHTML SET in an element-specific fragment context: assigning
    // table-cell markup to a <tr> element must parse the bare <td>s in the
    // "in row" context and yield two <td> element children (not text, not
    // dropped). Build the <tr> via createElement so its tag drives the
    // fragment context, attach it to #box so a DOM re-walk can find it.
    run(RunExpectConsole(doc, dom,
                         "var box=document.getElementById('box');"
                         "var tr=document.createElement('tr');"
                         "tr.id='row';"
                         "box.appendChild(tr);"
                         "tr.innerHTML='<td>hi</td><td>x</td>';"
                         "console.log(tr.children.length + ',' +"
                         " tr.children[0].tagName + ',' + tr.children[1].tagName);",
                         "2,TD,TD\n"));

    // Independent DOM walk: the <tr> now has exactly two <td> element
    // children with the expected text, proving the table-context fragment
    // parse landed real <td> nodes in the live tree.
    {
        Node* row = FindElementById(doc, "row");
        Node* first = row ? row->firstChild : nullptr;
        Node* second = first ? first->nextSibling : nullptr;
        char fbuf[8];
        char sbuf[8];
        u32 fn = first ? web::CollectText(first, fbuf, sizeof(fbuf)) : 0;
        u32 sn = second ? web::CollectText(second, sbuf, sizeof(sbuf)) : 0;
        run(first && first->kind == NodeKind::Element && duetos::core::StrEqual(first->tag, "td") && second &&
            second->kind == NodeKind::Element && duetos::core::StrEqual(second->tag, "td") &&
            second->nextSibling == nullptr && fn == 2 && duetos::core::StrEqual(fbuf, "hi") && sn == 1 &&
            duetos::core::StrEqual(sbuf, "x"));
    }

    // 12. getElementsByTagName('li').length over the whole document.
    run(RunExpectConsole(doc, dom, "console.log(document.getElementsByTagName('li').length);", "3\n"));

    // 13. getElementsByClassName('item').length (two of the three <li>).
    run(RunExpectConsole(doc, dom, "console.log(document.getElementsByClassName('item').length);", "2\n"));

    // 14. querySelector('.lead') returns the right element (the <p class=lead>),
    // and querySelector('li.active') matches the compound (tag + class).
    run(RunExpectConsole(doc, dom,
                         "console.log(document.querySelector('.lead').textContent + ',' +"
                         " document.querySelector('li.active').textContent + ',' +"
                         " document.querySelector('#list').tagName);",
                         "First,B,UL\n"));

    // 15. querySelectorAll('.item') returns a JS array of both matches; the
    // first carries text 'A'. Also exercise '*' via getElementsByTagName on
    // a scoped element below.
    run(RunExpectConsole(doc, dom,
                         "var all=document.querySelectorAll('.item');"
                         "console.log(all.length + ',' + all[0].textContent + ',' + all[1].textContent);",
                         "2,A,B\n"));

    // 16. Element-scoped querySelectorAll / getElementsByTagName: rooted at
    // <ul id=list>, 'li' finds the three list items (and only those).
    run(RunExpectConsole(doc, dom,
                         "var ul=document.getElementById('list');"
                         "console.log(ul.querySelectorAll('li').length + ',' +"
                         " ul.getElementsByTagName('li').length + ',' +"
                         " ul.getElementsByClassName('item').length);",
                         "3,3,2\n"));

    // 17. classList.add / contains: add a token, observe membership flips to
    // true and the className attribute reflects it.
    run(RunExpectConsole(doc, dom,
                         "var li=document.querySelector('li');" // the first <li class='item'>
                         "var before=li.classList.contains('x');"
                         "li.classList.add('x');"
                         "console.log(before + ',' + li.classList.contains('x') + ',' + li.className);",
                         "false,true,item x\n"));

    // 18. classList.remove: removing 'x' drops it but keeps 'item'.
    run(RunExpectConsole(doc, dom,
                         "var li=document.querySelector('li');"
                         "li.classList.remove('x');"
                         "console.log(li.classList.contains('x') + ',' + li.className);",
                         "false,item\n"));

    // 19. classList.toggle: toggling 'on' adds it (returns true), toggling
    // again removes it (returns false).
    run(RunExpectConsole(doc, dom,
                         "var li=document.querySelector('li');"
                         "var a=li.classList.toggle('on');"
                         "var hasAfterAdd=li.classList.contains('on');"
                         "var b=li.classList.toggle('on');"
                         "console.log(a + ',' + hasAfterAdd + ',' + b + ',' + li.classList.contains('on'));",
                         "true,true,false,false\n"));

    // Independent DOM walk: after the add/remove/toggle churn the first
    // <li>'s class attribute is back to exactly 'item' (no leftover tokens).
    {
        Node* list = FindElementById(doc, "list");
        Node* li = list ? list->firstChild : nullptr;
        const char* cls = li ? li->GetAttr("class") : nullptr;
        run(li && li->kind == NodeKind::Element && duetos::core::StrEqual(li->tag, "li") && cls &&
            duetos::core::StrEqual(cls, "item"));
    }

    // 20. addEventListener + click(): a click listener fires on el.click(),
    // mutating a closure-captured counter. Listeners live only for the
    // duration of one JsRunOnDocument call (the DomCtx — and its listener
    // table — is per-eval), so register AND dispatch in one script.
    run(RunExpectConsole(doc, dom,
                         "var n=0;"
                         "var t=document.getElementById('title');"
                         "t.addEventListener('click', function(e){ n=n+1; });"
                         "t.click();"
                         "console.log(n);",
                         "1\n"));

    // 21. event.target is the clicked element (its id reflects through the
    // event object passed to the handler).
    run(RunExpectConsole(doc, dom,
                         "var who='';"
                         "var t=document.getElementById('title');"
                         "t.addEventListener('click', function(e){ who=e.target.id + ',' + e.type; });"
                         "t.click();"
                         "console.log(who);",
                         "title,click\n"));

    // 22. Bubbling: a listener on an ANCESTOR fires when a descendant is
    // clicked. Click the first <li> (child of <ul id=list>); a listener on
    // the <ul> must also run. Order is target-then-ancestor.
    run(RunExpectConsole(doc, dom,
                         "var log='';"
                         "var ul=document.getElementById('list');"
                         "var li=ul.querySelector('li');"
                         "li.addEventListener('click', function(e){ log=log+'li'; });"
                         "ul.addEventListener('click', function(e){ log=log+'ul'; });"
                         "li.click();"
                         "console.log(log);",
                         "liul\n"));

    // 23. stopPropagation() halts bubbling: the target listener calls it,
    // so the ancestor listener never runs.
    run(RunExpectConsole(doc, dom,
                         "var log='';"
                         "var ul=document.getElementById('list');"
                         "var li=ul.querySelector('li');"
                         "li.addEventListener('click', function(e){ log=log+'li'; e.stopPropagation(); });"
                         "ul.addEventListener('click', function(e){ log=log+'ul'; });"
                         "li.click();"
                         "console.log(log);",
                         "li\n"));

    // 24. removeEventListener prevents the handler from firing: register a
    // named handler, remove it, then click — the counter stays 0.
    run(RunExpectConsole(doc, dom,
                         "var n=0;"
                         "var t=document.getElementById('title');"
                         "function h(e){ n=n+1; }"
                         "t.addEventListener('click', h);"
                         "t.removeEventListener('click', h);"
                         "t.click();"
                         "console.log(n);",
                         "0\n"));

    // 25. preventDefault() sets event.defaultPrevented, observable inside a
    // later (bubbling) listener on the same event.
    run(RunExpectConsole(doc, dom,
                         "var seen='';"
                         "var ul=document.getElementById('list');"
                         "var li=ul.querySelector('li');"
                         "li.addEventListener('click', function(e){ e.preventDefault(); });"
                         "ul.addEventListener('click', function(e){ seen=e.defaultPrevented; });"
                         "li.click();"
                         "console.log(seen);",
                         "true\n"));

    // 26. dispatchEvent with a custom type only fires listeners for that
    // type (a 'click' listener must NOT run for a dispatched 'tap').
    run(RunExpectConsole(doc, dom,
                         "var log='';"
                         "var t=document.getElementById('title');"
                         "t.addEventListener('click', function(e){ log=log+'c'; });"
                         "t.addEventListener('tap', function(e){ log=log+'t'; });"
                         "t.dispatchEvent('tap');"
                         "console.log(log);",
                         "t\n"));

    // 27. Capture phase ordering: a CAPTURE-phase listener on an ANCESTOR
    // must fire BEFORE the target's (bubble-phase) listener. Register the
    // ancestor listener with capture=true (boolean 3rd arg) and the target
    // listener with the default (bubble) form; clicking the target yields
    // ancestor-then-target order (the reverse of plain bubbling).
    run(RunExpectConsole(doc, dom,
                         "var log='';"
                         "var ul=document.getElementById('list');"
                         "var li=ul.querySelector('li');"
                         "ul.addEventListener('click', function(e){ log=log+'ulCap'; }, true);"
                         "li.addEventListener('click', function(e){ log=log+'li'; });"
                         "li.click();"
                         "console.log(log);",
                         "ulCapli\n"));

    // 28. `once` fires exactly once across TWO dispatches: a once listener
    // increments a counter, then two clicks leave the counter at 1 (the
    // listener auto-removed itself after the first fire). Uses the options
    // object form { once: true }.
    run(RunExpectConsole(doc, dom,
                         "var n=0;"
                         "var t=document.getElementById('title');"
                         "t.addEventListener('click', function(e){ n=n+1; }, { once: true });"
                         "t.click();"
                         "t.click();"
                         "console.log(n);",
                         "1\n"));

    // 29. removeEventListener with a MISMATCHED capture flag does NOT
    // remove: register a capture-phase listener, then attempt to remove it
    // with the default (bubble) form — the listener survives and still
    // fires. (type, fn, capture) is the identity key per the DOM spec.
    run(RunExpectConsole(doc, dom,
                         "var n=0;"
                         "var t=document.getElementById('title');"
                         "function h(e){ n=n+1; }"
                         "t.addEventListener('click', h, true);"
                         "t.removeEventListener('click', h);"
                         "t.click();"
                         "console.log(n);",
                         "1\n"));

    // ----------------------------------------------------------------
    // RETAINED CONTEXT: the listener a script registers must survive to
    // a LATER dispatch (the run→click gap). JsRunOnDocument is one-shot,
    // so these cases drive the JsDomContext API directly: Create once,
    // RunScript to register a listener, THEN DispatchClick — and assert
    // (by an independent DOM re-walk) that the listener fired across the
    // boundary. This is the whole point of the retained context.
    // ----------------------------------------------------------------
    {
        Arena dom2(g_selftestDomArena2, sizeof(g_selftestDomArena2));
        const char* html2 = "<html><body>"
                            "<button id='btn'>Click</button>"
                            "<span id='out'>idle</span>"
                            "</body></html>";
        Document* doc2 = ParseHtml(html2, u32(duetos::core::StrLen(html2)), dom2);

        // 30. Create + RunScript registers a click listener that, when
        // fired, mutates #out.textContent. The listener does NOT run yet.
        char console2[256];
        JsDomContext* ctx = JsDomContextCreate(doc2, dom2, console2, sizeof(console2));
        const char* reg = "var n=0;"
                          "document.getElementById('btn').addEventListener('click', function(e){"
                          " n=n+1;"
                          " document.getElementById('out').textContent='clicked';"
                          "});";
        bool ran = ctx && bool(JsDomContextRunScript(ctx, reg, u32(duetos::core::StrLen(reg))));
        run(ctx != nullptr && ran);

        // Before the click, #out is still 'idle' — the listener registered
        // but has not fired (proving registration alone does not mutate).
        {
            Node* out = FindElementById(doc2, "out");
            char buf[16];
            u32 n = out ? web::CollectText(out, buf, sizeof(buf)) : 0;
            run(out && n == 4 && duetos::core::StrEqual(buf, "idle"));
        }

        // 31. THE persistence check: dispatch a click to #btn THROUGH the
        // retained context (the listener was registered in a PRIOR
        // RunScript call). Re-walk the DOM and assert #out became
        // 'clicked' — proving the listener survived the run→dispatch gap.
        Node* btn = FindElementById(doc2, "btn");
        bool prevented = JsDomContextDispatchClick(ctx, btn);
        run(btn != nullptr && !prevented); // no preventDefault → false
        {
            Node* out = FindElementById(doc2, "out");
            char buf[16];
            u32 n = out ? web::CollectText(out, buf, sizeof(buf)) : 0;
            run(out && n == 7 && duetos::core::StrEqual(buf, "clicked"));
        }
    }

    // 32. preventDefault round-trip: a listener registered in one
    // RunScript that calls event.preventDefault() makes DispatchClick
    // return true; a fresh page whose listener does NOT call it returns
    // false. Two independent Create/RunScript/DispatchClick cycles.
    {
        Arena dom3(g_selftestDomArena2, sizeof(g_selftestDomArena2));
        const char* html3 = "<html><body><a id='lnk'>go</a></body></html>";
        Document* doc3 = ParseHtml(html3, u32(duetos::core::StrLen(html3)), dom3);
        char console3[128];

        // With preventDefault → DispatchClick returns true.
        JsDomContext* ctxP = JsDomContextCreate(doc3, dom3, console3, sizeof(console3));
        const char* regP = "document.getElementById('lnk').addEventListener('click',"
                           " function(e){ e.preventDefault(); });";
        bool okP = ctxP && bool(JsDomContextRunScript(ctxP, regP, u32(duetos::core::StrLen(regP))));
        Node* lnkP = FindElementById(doc3, "lnk");
        run(okP && JsDomContextDispatchClick(ctxP, lnkP) == true);

        // Re-create over the SAME page (resets the listener table) with a
        // listener that does NOT preventDefault → DispatchClick is false.
        JsDomContext* ctxN = JsDomContextCreate(doc3, dom3, console3, sizeof(console3));
        const char* regN = "document.getElementById('lnk').addEventListener('click',"
                           " function(e){ });";
        bool okN = ctxN && bool(JsDomContextRunScript(ctxN, regN, u32(duetos::core::StrLen(regN))));
        Node* lnkN = FindElementById(doc3, "lnk");
        run(okN && JsDomContextDispatchClick(ctxN, lnkN) == false);
    }

    // 33. HierarchyRequestError: a cyclic appendChild is REFUSED. Without
    // the ancestor check in AppendChild, `a.appendChild(a)` builds a
    // self-loop, and every element-scoped walker (querySelector →
    // LiteFindFirst, querySelectorAll / getElementsByTagName → LiteCollect
    // / CollectByTag) then recurses into it FOREVER — a guaranteed
    // guard-page kernel stack overflow from one line of page JS. The
    // refusal surfaces as a failed script run (the DOM spec's throw).
    {
        char consoleH[128];
        const char* selfLoop = "var a=document.createElement('div'); a.appendChild(a);";
        JsDomResult rSelf =
            JsRunOnDocument(doc, selfLoop, u32(duetos::core::StrLen(selfLoop)), dom, consoleH, sizeof(consoleH));
        run(!rSelf.status);

        // Two-node cycle: the first append is legal, the one that would
        // close the loop is not.
        const char* twoLoop = "var a=document.createElement('div');"
                              "var b=document.createElement('div');"
                              "a.appendChild(b); b.appendChild(a);";
        JsDomResult rTwo =
            JsRunOnDocument(doc, twoLoop, u32(duetos::core::StrLen(twoLoop)), dom, consoleH, sizeof(consoleH));
        run(!rTwo.status);

        // Positive control: a legitimate append still works, so the guard
        // rejects cycles and nothing else.
        run(RunExpectConsole(doc, dom,
                             "var p=document.createElement('div');"
                             "var c=document.createElement('div');"
                             "p.appendChild(c);"
                             "console.log(p.childNodes.length);",
                             "1\n"));
    }

    // 34. Per-tab isolated JsDomContext lifecycle (create / switch / destroy):
    // two live tabs own independent globals, DOM trees, and click listeners
    // without clobbering each other across switches; destroying tab A leaves
    // tab B fully functional and reclaims tab A's slot cleanly.
    {
        JsDomContextDestroyAll();
        alignas(16) static u8 tabDomBufA[32 * 1024];
        alignas(16) static u8 tabDomBufB[32 * 1024];
        Arena domA(tabDomBufA, sizeof(tabDomBufA));
        Arena domB(tabDomBufB, sizeof(tabDomBufB));
        const char* htmlA = "<html><body><button id='b'>a0</button></body></html>";
        const char* htmlB = "<html><body><button id='b'>b0</button></body></html>";
        Document* docA = ParseHtml(htmlA, u32(duetos::core::StrLen(htmlA)), domA);
        Document* docB = ParseHtml(htmlB, u32(duetos::core::StrLen(htmlB)), domB);
        char conA[128] = {};
        char conB[128] = {};

        JsDomContext* ctxA = JsDomContextCreateForTab(101u, docA, domA, conA, sizeof(conA));
        JsDomContext* ctxB = JsDomContextCreateForTab(202u, docB, domB, conB, sizeof(conB));
        run(ctxA != nullptr && ctxB != nullptr && ctxA != ctxB && JsDomContextLiveCount() == 2u &&
            JsDomContextActiveTabId() == 202u);

        const char* scriptA = "var tag='A'; document.getElementById('b').addEventListener('click', function(){"
                              " document.getElementById('b').textContent = tag + '_hit'; });";
        const char* scriptB = "var tag='B'; document.getElementById('b').addEventListener('click', function(){"
                              " document.getElementById('b').textContent = tag + '_hit'; });";
        const bool ranA = ctxA && bool(JsDomContextRunScript(ctxA, scriptA, u32(duetos::core::StrLen(scriptA))));
        const bool ranB = ctxB && bool(JsDomContextRunScript(ctxB, scriptB, u32(duetos::core::StrLen(scriptB))));
        run(ranA && ranB);

        // Switch back to tab A and click its button — must see 'A_hit', leaving tab B 'b0'.
        run(JsDomContextSwitchTab(101u) == ctxA && JsDomContextActiveTabId() == 101u);
        Node* btnA = FindElementById(docA, "b");
        Node* btnB = FindElementById(docB, "b");
        JsDomContextDispatchClick(ctxA, btnA);
        {
            char txtA[16] = {};
            char txtB[16] = {};
            const u32 nA = btnA ? web::CollectText(btnA, txtA, sizeof(txtA)) : 0u;
            const u32 nB = btnB ? web::CollectText(btnB, txtB, sizeof(txtB)) : 0u;
            run(nA == 5u && duetos::core::StrEqual(txtA, "A_hit") && nB == 2u && duetos::core::StrEqual(txtB, "b0"));
        }

        // Destroy tab A; tab B must stay live and still fire its click listener.
        JsDomContextDestroyForTab(101u);
        run(JsDomContextFindForTab(101u) == nullptr && JsDomContextLiveCount() == 1u &&
            JsDomContextSwitchTab(202u) == ctxB);
        JsDomContextDispatchClick(ctxB, btnB);
        {
            char txtB[16] = {};
            const u32 nB = btnB ? web::CollectText(btnB, txtB, sizeof(txtB)) : 0u;
            run(nB == 5u && duetos::core::StrEqual(txtB, "B_hit"));
        }

        JsDomContextDestroyAll();
        run(JsDomContextLiveCount() == 0u && JsDomContextActive() == nullptr);
    }

    // 35. Host-object kind checks (D-S1): page JS hands a DOM native the
    // wrong kind of host object as `this` through .call. Each call must
    // throw a catchable TypeError instead of reinterpreting the payload
    // (an event's EventState as an element's NodeBind, and the reverse),
    // and the document must be unchanged afterwards.
    {
        const char* prelude = "var f=null; var b=document.body;"
                              "b.addEventListener('click', function(e){ f=e; });"
                              "b.click(); var r='none';";
        const char* probes[] = {
            "try { b.appendChild.call(f, document.getElementById('box')); } catch (x) { r=x.name; }",
            "try { f.stopPropagation.call(b); } catch (x) { r=x.name; }",
            "try { b.getAttribute.call({}, 'id'); } catch (x) { r=x.name; }",
            "try { document.getElementById.call(b, 'box'); } catch (x) { r=x.name; }",
        };
        for (const char* probe : probes)
        {
            char script[512];
            u32 o = 0;
            for (const char* s = prelude; *s && o + 1 < sizeof(script); ++s)
                script[o++] = *s;
            for (const char* s = probe; *s && o + 1 < sizeof(script); ++s)
                script[o++] = *s;
            const char* tail = " console.log(r);";
            for (const char* s = tail; *s && o + 1 < sizeof(script); ++s)
                script[o++] = *s;
            script[o] = 0;
            run(RunExpectConsole(doc, dom, script, "TypeError\n"));
        }
        // The probes changed nothing: #box is still in place under <body>.
        Node* box = FindElementById(doc, "box");
        run(box != nullptr && box->parent != nullptr && box->parent->tag != nullptr &&
            duetos::core::StrEqual(box->parent->tag, "body"));
    }

    // 36. The listener table grows past the old 128 bound: a listener past slot 128 fires (the 150th of 200).
    run(RunExpectConsole(doc, dom,
                         "var box=document.getElementById('box'); var hit='';"
                         "function h(e){ hit=hit+e.type; }"
                         "for(var i=0;i<200;i++) box.addEventListener('t'+i,h);"
                         "box.dispatchEvent('t149');"
                         "console.log(hit);",
                         "t149\n"));

    // 37. Past kMaxListeners (512) live entries a registration is dropped and reported
    // exactly once in the page console.
    run(RunExpectConsole(doc, dom,
                         "var t=document.getElementById('title'); var add=t.addEventListener;"
                         "function h(){}"
                         "for(var i=0;i<514;i++) add.call(t,'x'+i,h);"
                         "console.log('done');",
                         "[web] addEventListener dropped: listener table full\ndone\n"));

    // 38. The 65th pending timer is dropped (undefined id) and reported once.
    run(RunExpectConsole(doc, dom,
                         "var a=0,b=0;"
                         "for(var i=0;i<66;i++){ var id=setTimeout(function(){},100000);"
                         " if(i==63) a=id; if(i==64) b=id; }"
                         "console.log((a>0)+','+(b===undefined));",
                         "[web] setTimeout dropped: timer table full\ntrue,true\n"));

    // 39. The table grows DURING dispatch (a click handler registers 40 listeners on a
    // 31-of-32 table): the `once` listener still fires exactly once.
    run(RunExpectConsole(doc, dom,
                         "var box2=document.getElementById('box'); var t2=document.getElementById('title'); var log='';"
                         "function o(){ log=log+'O'; } function o2(){}"
                         "function g(){ for(var k=0;k<40;k++) t2.addEventListener('z'+k,o2); }"
                         "box2.addEventListener('click',o,{once:true}); box2.addEventListener('click',g);"
                         "for(var i=0;i<29;i++) t2.addEventListener('y'+i,o2);"
                         "box2.click(); box2.click();"
                         "console.log(log);",
                         "O\n"));

    // 40. A listener registered inside a function call survives that call's arena scope.
    run(RunExpectConsole(doc, dom,
                         "var lg=''; var tgt=document.getElementById('box');"
                         "function reg(el,n){ el.addEventListener('click',function(){ lg=lg+n; }); }"
                         "for(var i=0;i<3;i++) reg(tgt,'r'+i);"
                         "for(var k=0;k<300;k++){ [k].map(function(x){ return [x,'s'+x]; }); }"
                         "tgt.click();"
                         "console.log(lg);",
                         "r0r1r2\n"));

    char numBuf[12];
    if (failIdx >= 0)
    {
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, u64(failIdx));
        ::duetos::arch::SerialWrite("[js-dom-selftest] FAIL (check ");
        WriteDec(u32(failIdx), numBuf);
        ::duetos::arch::SerialWrite(numBuf);
        ::duetos::arch::SerialWrite(")\n");
        return;
    }

    ::duetos::arch::SerialWrite("[js-dom-selftest] PASS (");
    WriteDec(u32(total), numBuf);
    ::duetos::arch::SerialWrite(numBuf);
    ::duetos::arch::SerialWrite("/");
    ::duetos::arch::SerialWrite(numBuf);
    ::duetos::arch::SerialWrite(")\n");
}

} // namespace duetos::web
