/*
 * What indexing a non-ASCII string costs a page script, and that it is right.
 *
 * Strings are stored as WTF-8, so finding UTF-16 unit N of a non-ASCII string
 * means walking the text. That walk must count against the step budget: a page
 * timer runs with the compositor waiting for it. A loop over the text must stay
 * as cheap as over ASCII text, also when it looks at the neighbours of a
 * character or runs backwards, or ordinary pages in other scripts than Latin
 * run out of budget. Comparing two long strings counts by the length compared,
 * and so do turning a long text into a number and replacing text.
 *
 * Cost(src) is the smallest step budget under which `src` finishes.
 */

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <string>
#include <vector>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "host_test_helper.h"
#include "web/js/engine.h"
#include "web/js/interp.h"
#include "web/js/utf16.h"
#include "web/js/value.h"

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::core
{
[[noreturn]] void BoundsCheckedFailed(const char*, usize, usize)
{
    std::abort();
}
u64 RandomU64()
{
    return 0x123456789ABCDEF0ULL;
}
} // namespace duetos::core

namespace duetos::time
{
u64 RealtimeFiletime()
{
    return 116444736000000000ULL + 17000000000000000ULL;
}
} // namespace duetos::time

namespace
{

using namespace duetos;
using duetos::core::ErrorCode;
using duetos::core::Result;
using namespace duetos::web::js;

constexpr u64 kMaxBudget = 4'000'000;
constexpr u64 kTabArena = 256u << 10; // what a browser tab gives its scripts

struct Eval
{
    bool ok = false;
    ErrorCode err = ErrorCode::Ok;
    std::string text;
};

Eval Run(const std::string& src, u64 budget, u64 arenaBytes = 8u << 20)
{
    static std::vector<u8> arena(8u << 20);
    EvalConfig cfg;
    cfg.stepBudget = budget;
    JsValue v = JsValue::Undefined();
    char console[64] = {};
    Result<void> r =
        JsEval(src.c_str(), static_cast<u32>(src.size()), &v, console, sizeof(console), cfg, arena.data(), arenaBytes);
    Eval out;
    out.ok = r.has_value();
    if (!r)
        out.err = r.error();
    else if (v.type == JsType::String && v.as.str)
        out.text.assign(v.as.str->data, v.as.str->len);
    else if (v.IsNumber() && v.as.num.isInt)
        out.text = std::to_string(v.as.num.ival);
    else if (v.type == JsType::Boolean)
        out.text = v.as.boolean ? "true" : "false";
    return out;
}

i64 Cost(const std::string& expr)
{
    // The last walk of a script is on credit; the steps after it pay.
    const std::string src = expr + " var end=1; end;";
    const Eval full = Run(src, kMaxBudget);
    if (!full.ok)
    {
        std::fprintf(stderr, "  does not finish (error %u): %s\n", static_cast<unsigned>(full.err), src.c_str());
        EXPECT_TRUE(full.ok);
        return 0;
    }
    u64 low = 0; // too little
    u64 high = kMaxBudget;
    while (high - low > 1)
    {
        const u64 mid = low + (high - low) / 2;
        (Run(src, mid).ok ? high : low) = mid;
    }
    return static_cast<i64>(high);
}

// 30,000 two-byte characters.
const std::string kLong = "var s='\xC3\xA9'.repeat(30000); ";

void TestFarIndexIsCharged()
{
    const struct
    {
        const char* near;
        const char* far;
    } pairs[] = {
        {"s.charCodeAt(0);", "s.charCodeAt(29999);"},
        {"s.charAt(0);", "s.charAt(29999);"},
        {"s.at(0);", "s.at(29999);"},
        {"s.codePointAt(0);", "s.codePointAt(29999);"},
        {"s[0];", "s[29999];"},
        {"s.slice(0,1);", "s.slice(29998,29999);"},
        {"s.slice(0,2);", "s.slice(0,29999);"}, // the walk to the end; the copy alone is about 120 steps
        {"s.substring(0,1);", "s.substring(29998,29999);"},
        {"s.substr(0,1);", "s.substr(29998,1);"},
        // `y` looks at one place only; the offset of the match still has to
        // be turned into a unit index.
        {"var r=/\xC3\xA9/y; r.lastIndex=0; r.exec(s).index;",
         "var r=/\xC3\xA9/y; r.lastIndex=59998; r.exec(s).index;"},
    };
    for (const auto& p : pairs)
    {
        const i64 extra = Cost(kLong + p.far) - Cost(kLong + p.near);
        if (extra < 300)
            std::fprintf(stderr, "  %s costs only %lld steps more than the start of the text\n", p.far,
                         static_cast<long long>(extra));
        EXPECT_TRUE(extra >= 300);
    }
    // Jumping between two distant places pays for every walk.
    EXPECT_TRUE(Run(kLong + "for(var i=0;i<8000;i++){ s.charCodeAt(29999); s.charCodeAt(15000); }", 500'000).err ==
                ErrorCode::Timeout);
}

// Every way a script compares two strings; '@' stands for the second one.
const char* const kComparisons[] = {
    "s===@;",
    "s!==@;",
    "s==@;",
    "s!=@;",
    "s<@;",
    "s>@;",
    "s<=@;",
    "s>=@;",
    "switch(s){case @: 1;}",
    "Object.is(s,@);",
    "[s].indexOf(@);",
    "[s].includes(@);",
    "[s,@].sort();",
    "s.startsWith(@);",
    "s.endsWith(@);",
    "s.includes(@);",
};

// `head` defines s, t and d. Comparing s with t looks at 30,000 characters;
// d differs from s in the first one.
void ExpectLongComparisonsCharged(const std::string& head, const char* what)
{
    for (const char* expr : kComparisons)
    {
        std::string longWalk = head + expr;
        std::string different = longWalk;
        longWalk[longWalk.find('@')] = 't';
        different[different.find('@')] = 'd';
        const i64 extra = Cost(longWalk) - Cost(different);
        if (extra < 300 || extra > 2000)
            std::fprintf(stderr, "  %s, %s: %lld steps more than for a difference at the start\n", what, expr,
                         static_cast<long long>(extra));
        EXPECT_TRUE(extra >= 300);
        EXPECT_TRUE(extra <= 2000);
    }
}

void TestComparingIsChargedByLength()
{
    for (const char* ch : {"x", "\xC3\xA9"})
    {
        const std::string body = std::string("'") + ch + "'.repeat(30000)";
        const std::string head = "var s=" + body + "+'yy',t=" + body + "+'yy',d='zz'+" + body + "; ";
        ExpectLongComparisonsCharged(head, ch[0] == 'x' ? "equal ASCII" : "equal non-ASCII");
        // A difference at the start costs what a short string costs.
        EXPECT_TRUE(Cost(head + "s===d;") <= Cost(head + "s==='q';") + 2);
        EXPECT_TRUE(Cost(head + "s<d;") <= Cost(head + "s<'q';") + 2);
    }
}

// Work on texts of less than 64 characters adds up to whole steps.
void TestShortTextsAddUp()
{
    const std::string head = "var s='x'.repeat(40)+'y',t='x'.repeat(40)+'y',d='z'.repeat(41),q=' ',w=' '.repeat(41); "
                             "for(var i=0;i<640;i++) ";
    const struct
    {
        const char* reads;
        const char* readsLittle;
    } pairs[] = {{"s===t;", "s===d;"}, {"s<t;", "s<d;"}, {"+w;", "+q;"}, {"w.trim();", "q.trim();"}};
    for (const auto& p : pairs)
    {
        const i64 extra = Cost(head + p.reads) - Cost(head + p.readsLittle);
        if (extra < 380 || extra > 440)
            std::fprintf(stderr, "  640 times %s: %lld steps for 26,000 characters\n", p.reads,
                         static_cast<long long>(extra));
        EXPECT_TRUE(extra >= 380);
        EXPECT_TRUE(extra <= 440);
    }
}

// Strings that share 30,000 ASCII characters and differ after them.
void TestLateDifferenceIsCharged()
{
    const struct
    {
        const char* what;
        const char* sTail;
        const char* tTail;
    } pairs[] = {
        {"ASCII, last character differs", "a", "b"},
        {"same with a non-ASCII tail", "a\xC3\xA9", "b\xC3\xA9"},
        {"same with tails of different byte length", "a\xC3\xA9", "b"},
        {"the non-ASCII character differs", "\xC3\xA9", "\xC3\xA8"},
    };
    for (const auto& p : pairs)
    {
        const std::string head =
            std::string("var p='x'.repeat(30000),s=p+'") + p.sTail + "',t=p+'" + p.tTail + "',d='z'+p; ";
        ExpectLongComparisonsCharged(head, p.what);
    }
}

// The reported count covers the bytes two strings share, whatever ends the
// comparison: ASCII, a sequence, half a sequence or the end of either string.
void TestLookedCoversTheSharedBytes()
{
    std::vector<std::string> texts = {""};
    for (size_t from = 0, depth = 0; depth < 3; ++depth)
    {
        const size_t to = texts.size();
        for (; from < to; ++from)
            for (const char* piece : {"a", "b", "\xC3\xA9", "\xE4\xB8\xAD", "\xF0\x9F\x98\x80", "\xE4", "\x80"})
                texts.push_back(texts[from] + piece);
    }
    EXPECT_EQ(texts.size(), static_cast<size_t>(1 + 7 + 49 + 343));
    for (const std::string& a : texts)
        for (const std::string& b : texts)
        {
            JsString x{a.data(), static_cast<u32>(a.size()), 0, 0};
            JsString y{b.data(), static_cast<u32>(b.size()), 0, 0};
            u32 shared = 0;
            while (shared < x.len && shared < y.len && a[shared] == b[shared])
                ++shared;
            // A difference inside a sequence may end the count at its start.
            const u32 least = shared > 3u ? shared - 3u : 0u;
            const bool ascii = JsStrIsAscii(&x) && JsStrIsAscii(&y);

            u32 looked = 99;
            const int order = CompareStringsUtf16(&x, &y, &looked);
            EXPECT_EQ(order, CompareStringsUtf16(&x, &y));
            EXPECT_TRUE(looked >= (ascii ? shared : least) && looked <= x.len);

            looked = 99;
            EXPECT_EQ(StrictEquals(JsValue::Str(&x), JsValue::Str(&y), &looked), order == 0);
            // ASCII strings of different length differ without a look.
            EXPECT_TRUE(looked >= (ascii ? (x.len == y.len ? shared : 0u) : least) && looked <= x.len);
        }
}

void TestArraySearchIsChargedByLength()
{
    for (const char* call : {"a.indexOf(-1);", "a.includes(-1);"})
    {
        const std::string head = "var a=[]; for(var i=0;i<6400;i++) a.push(i); ";
        const i64 extra = Cost(head + call) - Cost(head + "a.indexOf(0);");
        if (extra < 90)
            std::fprintf(stderr, "  %s over 6,400 elements costs %lld steps\n", call, static_cast<long long>(extra));
        EXPECT_TRUE(extra >= 90);
    }
    // One call that compares many long strings ends when the steps do.
    const std::string many = "var s='x'.repeat(30000)+'y',t='x'.repeat(30000)+'z',a=[]; "
                             "for(var i=0;i<200;i++) a.push(s); a.indexOf(t);";
    EXPECT_TRUE(Run(many, 50'000).err == ErrorCode::Timeout);
}

void TestSplitIsChargedByLength()
{
    for (const char* ch : {"\xC3\xA9", "x"})
    {
        const std::string head = std::string("var s='") + ch + "'.repeat(";
        const i64 small = Cost(head + "500); s.split('');");
        const i64 large = Cost(head + "4500); s.split('');");
        if (large - small < 4000)
            std::fprintf(stderr, "  4,000 more characters cost %lld steps\n", static_cast<long long>(large - small));
        EXPECT_TRUE(large - small >= 4000);
        EXPECT_TRUE(large - small < 4 * 4000);
    }
    // The text is copied also when nothing is searched for or found.
    for (const char* ch : {"x", "\xC3\xA9"})
    {
        const std::string head = std::string("var s='") + ch + "'.repeat(30000),q='" + ch + "',u=s+'y',v='y'+s; ";
        for (const char* use :
             {".split();", ".split(5);", ".split(u);", ".split(v);", ".split('y');", ".split(/^/);", ".split(/^y/);"})
        {
            const i64 extra = Cost(head + "s" + use) - Cost(head + "q" + use);
            if (extra < 300)
                std::fprintf(stderr, "  %s of 30,000 characters costs %lld steps more than of one\n", use,
                             static_cast<long long>(extra));
            EXPECT_TRUE(extra >= 300);
        }
        // A separator that is nearly as long as the text ends the search early.
        const i64 nearly = Cost(head + "s.split('y'+s.slice(2));") - Cost(head + "q.split('y'+s.slice(2));");
        if (nearly < 300)
            std::fprintf(stderr, "  a separator one shorter than the text: %lld steps\n",
                         static_cast<long long>(nearly));
        EXPECT_TRUE(nearly >= 300);
    }
}

// Every way a script turns text into a number; '@' stands for the text.
void TestNumberParsingIsChargedByLength()
{
    const struct
    {
        const char* what;
        const char* longText;
        const char* shortText;
        std::vector<const char*> uses;
    } groups[] = {
        {"digits",
         "'1'.repeat(30000)",
         "'1'",
         {"@==5;",
          "5==@;",
          "@!=5;",
          "@==true;",
          "[@]==5;",
          "@<5;",
          "5>=@;",
          "+@;",
          "-@;",
          "@*1;",
          "@-1;",
          "var t=@; t++;",
          "isNaN(@);",
          "isFinite(@);",
          "parseInt(@);",
          "parseInt(@,8);",
          "parseFloat(@);",
          "JSON.parse(@);",
          "'abc'.lastIndexOf('b',@);",
          "RegExp('['+@+']');",
          "'a'.search('['+@+']');"}},
        {"a fraction", "'0.'+'1'.repeat(30000)", "'0.1'", {"@==5;", "+@;", "parseFloat(@);", "JSON.parse(@);"}},
        {"zeros", "'0'.repeat(30000)", "'0'", {"@==5;", "+@;", "parseFloat(@);", "String.fromCodePoint(@);"}},
        {"hexadecimal digits", "'0x'+'a'.repeat(30000)", "'0xa'", {"@==5;", "+@;", "parseInt(@);"}},
        {"spaces", "' '.repeat(30000)", "' '", {"@==5;", "+@;", "parseInt(@);", "parseFloat(@);", "Date.parse(@);"}},
        {"a date", "'2020-01-01T00:00:00.'+'1'.repeat(30000)", "'2020-01-01'", {"Date.parse(@);", "new Date(@);"}},
    };
    for (const auto& g : groups)
        for (const std::string use : g.uses)
        {
            const std::string head = std::string("var s=") + g.longText + ",q=" + g.shortText + "; ";
            const size_t at = use.find('@');
            const i64 extra = Cost(head + use.substr(0, at) + "s" + use.substr(at + 1)) -
                              Cost(head + use.substr(0, at) + "q" + use.substr(at + 1));
            if (extra < 300 || extra > 2000)
                std::fprintf(stderr, "  %s, %s: %lld steps more than for a short text\n", g.what, use.c_str(),
                             static_cast<long long>(extra));
            EXPECT_TRUE(extra >= 300);
            EXPECT_TRUE(extra <= 2000);
        }
    // Ordinary numbers cost what they did, and a prefix parse only pays for
    // what it reads.
    for (const char* use : {"q==5;", "q<5;", "+q;", "parseInt(q);", "parseFloat(q);", "JSON.parse(q);"})
        EXPECT_EQ(Cost(std::string("var q='-1234.5678'; ") + use), Cost(std::string("var q='7'; ") + use));
    for (const char* call : {"parseInt", "parseFloat"})
        EXPECT_EQ(Cost(std::string("var s='12px'+'y'.repeat(30000); ") + call + "(s);"),
                  Cost(std::string("var s='12px'+'y'.repeat(30000); ") + call + "('12px');"));
    EXPECT_TRUE(Run("var s='1'.repeat(50000),n=0; for(var i=0;i<2000;i++) if(s==5) n++; 1;", 500'000).err ==
                ErrorCode::Timeout);
    // One call that parses many long strings ends when the steps do: it does
    // not get as far as the argument that is no code point.
    const std::string many = "var s='0'.repeat(30000),a=[]; for(var i=0;i<50;i++) a.push(s); a.push(-1); "
                             "String.fromCodePoint(...a);";
    EXPECT_TRUE(Run(many, 15'000).err == ErrorCode::Timeout);
    EXPECT_TRUE(Run(many, 50'000).err == ErrorCode::InvalidArgument);
}

// Natives that read a whole text and keep nothing of it, so that the memory a
// tab has does not limit them either.
void TestReadingIsChargedByLength()
{
    const std::string head = "var s=' '.repeat(30000),q=' '; ";
    for (const std::string use :
         {"@.trim();", "@.trimStart();", "@.trimEnd();", "console.log(@);", "console.log(1,@);"})
    {
        const size_t at = use.find('@');
        const i64 extra = Cost(head + use.substr(0, at) + "s" + use.substr(at + 1)) -
                          Cost(head + use.substr(0, at) + "q" + use.substr(at + 1));
        if (extra < 300 || extra > 2000)
            std::fprintf(stderr, "  %s: %lld steps more than for a short text\n", use.c_str(),
                         static_cast<long long>(extra));
        EXPECT_TRUE(extra >= 300);
        EXPECT_TRUE(extra <= 2000);
    }
}

// replace and replaceAll read the replacement once per match and copy the
// result; '@' stands for a long text.
void TestReplacingIsChargedByLength()
{
    const std::string head = "var s='x'.repeat(30000),q='x'; ";
    for (const std::string use : {
             "'x'.replace('x',@);",
             "'x'.replaceAll('x',@);",
             "'\xC3\xA9'.replace('\xC3\xA9',@);",
             "'x'.replace(/x/,@);",
             "'x'.replaceAll(/x/g,@);",
             "'x'.replace('x',function(){return @;});",
             "'\xC3\xA9'.replace('\xC3\xA9',function(){return @;});",
             "'x'.replace(/x/,function(){return @;});",
             // The text around a match found at once.
             "@.replace('','y');",
             "@.replace(/^/,'y');",
             // What was copied before a replacer throws.
             "try{'xx'.replaceAll('x',function(m,i){if(i)throw 1; return @;});}catch(e){}",
             "try{'xx'.replace(/x/g,function(m,i){if(i)throw 1; return @;});}catch(e){}",
         })
    {
        const size_t at = use.find('@');
        const i64 extra = Cost(head + use.substr(0, at) + "s" + use.substr(at + 1)) -
                          Cost(head + use.substr(0, at) + "q" + use.substr(at + 1));
        if (extra < 300 || extra > 2000)
            std::fprintf(stderr, "  %s: %lld steps more than for a short text\n", use.c_str(),
                         static_cast<long long>(extra));
        EXPECT_TRUE(extra >= 300);
        EXPECT_TRUE(extra <= 2000);
    }
    // Every match pays, also when the replacement adds nothing to the result.
    const struct
    {
        const char* one;
        const char* eight;
    } matches[] = {
        {"'x'.replaceAll('x',s);", "'xxxxxxxx'.replaceAll('x',s);"},
        {"'x'.replace(/x/g,s);", "'xxxxxxxx'.replace(/x/g,s);"},
        {"'x'.replace(/x()/g,e);", "'xxxxxxxx'.replace(/x()/g,e);"},
        {"'x'.replace(/(?<n>)x/g,m);", "'xxxxxxxx'.replace(/(?<n>)x/g,m);"},
        {"''.replaceAll('',p);", "'xxxxxxx'.replaceAll('',p);"},
        {"''.replaceAll(/(?:)/g,p);", "'xxxxxxx'.replaceAll(/(?:)/g,p);"},
    };
    for (const auto& m : matches)
    {
        const std::string texts = head + "var e='$1'.repeat(15000),m='$<n>'.repeat(7500),p='$&'.repeat(15000); ";
        const i64 extra = Cost(texts + m.eight) - Cost(texts + m.one);
        if (extra < 7 * 400)
            std::fprintf(stderr, "  %s: seven more matches cost %lld steps\n", m.eight, static_cast<long long>(extra));
        EXPECT_TRUE(extra >= 7 * 400);
    }
    // A `$<` that is never closed looks for its `>` once per match, not once
    // per `$<`. No step shows that, so this measures processor time: five
    // matches read 1.2 million characters instead of 72 billion.
    const std::clock_t begin = std::clock();
    const Eval open = Run("var m='$<$<'.repeat(60000); 'xxxxx'.replace(/(?<n>x)/g,m).length;", kMaxBudget);
    const double seconds = static_cast<double>(std::clock() - begin) / CLOCKS_PER_SEC;
    if (open.text != "1200000" || seconds >= 2.0)
        std::fprintf(stderr, "  unclosed $<: \"%s\", error %u, %.2f s\n", open.text.c_str(),
                     static_cast<unsigned>(open.err), seconds);
    EXPECT_TRUE(open.text == "1200000");
    EXPECT_TRUE(seconds < 2.0);
}

// A text without a match is returned as it is and a replacer gets the text
// itself, so neither takes memory for a copy.
void TestReplacingKeepsNoSpareCopies()
{
    // A tab has 256 KiB; a hundred copies are 1 MB.
    const std::string head = "var s=('x'.repeat(99)+' ').repeat(100),a=[],n=0,r=/q/; ";
    for (const char* use : {
             "for(var i=0;i<100;i++) a.push(s.replace('q','')); a[99]===s;",
             "for(var i=0;i<100;i++) a.push(s.replace('\xC3\xA9','')); a[99]===s;",
             "for(var i=0;i<100;i++) a.push(s.replace(5,'')); a[99]===s;",
             "for(var i=0;i<100;i++) a.push(s.replace(r,'')); a[99]===s;",
             "r=/ /y; for(var i=0;i<100;i++){ r.lastIndex=99999; a.push(s.replace(r,'')); } a[99]===s;",
             "s.replace(/ /g,function(m,i,t){ if(t===s) n++; return m; })===s && n===100;",
         })
    {
        const Eval e = Run(head + use, kMaxBudget, kTabArena);
        if (e.text != "true")
            std::fprintf(stderr, "  error %u, \"%s\": %s\n", static_cast<unsigned>(e.err), e.text.c_str(), use);
        EXPECT_TRUE(e.text == "true");
    }
}

void TestNumbersFromLongText()
{
    const struct
    {
        const char* src;
        const char* want;
    } cases[] = {
        {"var s='1'.repeat(400); [+s, s==Infinity, parseFloat(s), +('-'+s)].join();",
         "Infinity,true,Infinity,-Infinity"},
        {"+('0x'+'f'.repeat(400)) === Infinity;", "true"},
        {"isNaN('1'.repeat(400)+'x');", "true"},
        {"+('0.'+'5'.repeat(400)) === +('0.'+'5'.repeat(60));", "true"},
        {"+('0'.repeat(30000)+'7');", "7"},
        {"+('0.'+'0'.repeat(400)+'5') === 0;", "true"},
        {"[+('1'.repeat(30)) > 1e29, +('1'.repeat(30)) < 1.2e29, +('1'.repeat(39)) < Infinity].join();",
         "true,true,true"},
        {"[parseInt('1'.repeat(400)), parseInt('1'.repeat(300)), parseInt('1'.repeat(400), 2) === 2 ** 400 - "
         "1].join();",
         "Infinity,1.1111111111111112e+299,true"},
        {"[parseInt('  -42px'), parseInt('0x1F'), parseInt('z',36), parseInt('') === parseInt('')].join();",
         "-42,31,35,false"},
        {"[parseFloat('  3e2abc'), parseFloat('.') === parseFloat('.')].join();", "300,false"},
    };
    for (const auto& c : cases)
    {
        const Eval e = Run(c.src, kMaxBudget);
        if (!e.ok || e.text != c.want)
            std::fprintf(stderr, "  %s\n    got \"%s\", want \"%s\"\n", c.src, e.text.c_str(), c.want);
        EXPECT_TRUE(e.ok && e.text == c.want);
    }
}

void TestLoopsStayAsCheapAsAscii()
{
    const char* const loops[] = {
        "for(var i=0;i<s.length;i++) n+=s.charCodeAt(i);",
        "for(var i=s.length-1;i>=0;i--) n+=s.charCodeAt(i);",
        "for(var i=0;i<s.length;i++) if(s[i]===' ' || s[i]==='z') n++;",
        "for(var i=0;i<s.length-1;i++) if(s[i]!==s[i+1]) n++;",
        "for(var i=1;i<s.length;i++) n+=s.charCodeAt(i)-s.charCodeAt(i-1);",
        "for(var i=s.length-1;i>0;i--) if(s.charAt(i)!==s.charAt(i-1)) n++;",
        "for(var i=0;i<s.length;i++) if(s.slice(i,i+3)==='z') n++;",
        "for(var i=0;i<s.length;i++) if(s[i]!==s[0]) n++;",
    };
    for (const char* loop : loops)
    {
        const std::string rest = std::string("'.repeat(4000); var n=0; ") + loop;
        const i64 ascii = Cost("var s='x" + rest);
        for (const char* ch : {"\xC3\xA9", "\xE4\xB8\xAD"})
        {
            const i64 other = Cost(std::string("var s='") + ch + rest);
            if (other > ascii + ascii / 10)
                std::fprintf(stderr, "  %lld steps, ASCII %lld: %s\n", static_cast<long long>(other),
                             static_cast<long long>(ascii), loop);
            EXPECT_TRUE(other <= ascii + ascii / 10);
        }
        // What a page has: the default budget and a tab's memory.
        const Eval page =
            Run(std::string("var s='\xD0\xB6'.repeat(30000); var n=0; function f(){ ") + loop + " } f(); 'done';",
                EvalConfig{}.stepBudget, kTabArena);
        if (page.text != "done")
            std::fprintf(stderr, "  30,000 letters do not finish (error %u): %s\n", static_cast<unsigned>(page.err),
                         loop);
        EXPECT_TRUE(page.text == "done");
    }
}

// The remembered position must never change an answer: compare with a plain
// walk for every index, whatever was looked up before.
void TestAnyOrderGivesTheSameAnswer()
{
    std::vector<std::string> texts = {
        "a\xC3\xA9\xE4\xB8\xAD\xF0\x9F\x98\x80z\xF0\x9F\x98\x80\xF0\x9F\x98\x80q\xC3\xA9",
        "\xF0\x9F\x98\x80",
        // Broken bytes, a lone surrogate and a cut-off sequence at the end.
        "\x80\xBFx\xED\xA0\x80\xC3\xE4\xB8y\xF0\x9F\x98",
        // Stray bytes after sequences that are already complete.
        "\xF0\x9F\x98\x80\x80\x80\xC3\xA9\xA9\xE4\xB8\xAD\x80\x80\x80\x80\x80q\xF4\x90\x80\x80",
    };
    // Again far from the start, where a string remembers its position.
    for (size_t i = 0, n = texts.size(); i < n; ++i)
    {
        std::string head;
        for (int k = 0; k < 70; ++k)
            head += "\xC3\xA9";
        texts.push_back(head + texts[i]);
    }
    for (const std::string& t : texts)
    {
        std::vector<u32> units;     // by walking
        std::vector<u32> unitStart; // byte offset of the sequence a unit is in
        std::vector<bool> low;
        for (u32 i = 0; i < t.size();)
        {
            u32 cp = 0;
            const u32 n = Wtf8Decode(t.data(), static_cast<u32>(t.size()), i, cp);
            if (cp >= 0x10000u)
            {
                units.push_back(0xD800u | ((cp - 0x10000u) >> 10));
                units.push_back(0xDC00u | ((cp - 0x10000u) & 0x3FFu));
                unitStart.insert(unitStart.end(), 2, i);
                low.insert(low.end(), {false, true});
            }
            else
            {
                units.push_back(cp);
                unitStart.push_back(i);
                low.push_back(false);
            }
            i += n;
        }
        const JsString s{t.data(), static_cast<u32>(t.size()), 0, 0};
        const u32 count = static_cast<u32>(units.size());
        EXPECT_EQ(JsStrUnitLen(&s), count);
        for (u32 first = 0; first <= count; ++first)
            for (u32 second = 0; second <= count; ++second)
                for (const u32 u : {first, second})
                {
                    bool mid = false;
                    const u32 b = JsStrUnitToByte(&s, u, &mid);
                    EXPECT_EQ(b, u < count ? unitStart[u] : static_cast<u32>(t.size()));
                    EXPECT_EQ(mid, u < count && low[u]);
                    if (u < count)
                        EXPECT_EQ(JsStrUnitAt(&s, u), units[u]);
                    if (!mid)
                        EXPECT_EQ(JsStrByteToUnit(&s, b), u);
                }
    }
}

void TestResultsFromScripts()
{
    const struct
    {
        const char* src;
        const char* want;
    } cases[] = {
        {"var s='a\xC3\xA9\xF0\x9F\x98\x80z'; [s.charCodeAt(4), s.charCodeAt(1), s.charCodeAt(3), "
         "s.charCodeAt(2)].join();",
         "122,233,56832,55357"},
        {"var s='a\xC3\xA9\xF0\x9F\x98\x80z'; s[4] + s[1] + s[0];", "z\xC3\xA9"
                                                                    "a"},
        // A slice that starts and ends inside a pair, after a look at the end.
        {"var s='\xF0\x9F\x98\x80q\xF0\x9F\x98\x80'; s.charAt(4); var t=s.slice(1,4);"
         " [t.length, t.charCodeAt(0), t.charCodeAt(1), t.charCodeAt(2)].join();",
         "3,56832,113,55357"},
        {"'a\xF0\x9F\x98\x80\xC3\xA9'.split('').length;", "4"},
        {"var p='a\xF0\x9F\x98\x80\xC3\xA9'.split(''); [p[1].charCodeAt(0), p[2].charCodeAt(0), p[3]].join();",
         "55357,56832,\xC3\xA9"},
        {"'a\xF0\x9F\x98\x80\xC3\xA9'.split('').join('') === 'a\xF0\x9F\x98\x80\xC3\xA9';", "true"},
        {"var o=[]; '\xC3\xA9x\xF0\x9F\x98\x80x\xC3\xA9x'.replace(/x/g, function(m, i){ o.push(i); return m; }); "
         "o.join();",
         "1,4,6"},
        {"'\xC3\xA9\xF0\x9F\x98\x80x'.search(/x/);", "3"},
        {"['aXbX'.replace('X','[$&$$$1]'), 'aXbX'.replaceAll('X','$'), 'ab'.replaceAll('','-')].join();",
         "a[X$$1]bX,a$b$,-a-b-"},
        {"['abab'.replace(/(b)(z)?/g,'<$1$2$&$$>'), 'ab'.replace(/z/,'q'), 'ab'.replace(/$/,'c')].join();",
         "a<bb$>a<bb$>,ab,abc"},
        // `$<` without a `>` after it is plain text, also after a closed one.
        {"['x'.replace(/(?<n>x)/,'$<$<n>'), 'x'.replace(/(?<n>x)/,'$<n>$<$<n'), 'x'.replace(/x/,'$<n>')].join();",
         ",x$<$<n,$<n>"},
    };
    for (const auto& c : cases)
    {
        const Eval e = Run(c.src, kMaxBudget);
        if (!e.ok || e.text != c.want)
            std::fprintf(stderr, "  %s\n    got \"%s\", want \"%s\"\n", c.src, e.text.c_str(), c.want);
        EXPECT_TRUE(e.ok && e.text == c.want);
    }
}

} // namespace

int main()
{
    TestFarIndexIsCharged();
    TestComparingIsChargedByLength();
    TestShortTextsAddUp();
    TestLateDifferenceIsCharged();
    TestLookedCoversTheSharedBytes();
    TestArraySearchIsChargedByLength();
    TestSplitIsChargedByLength();
    TestNumberParsingIsChargedByLength();
    TestReadingIsChargedByLength();
    TestReplacingIsChargedByLength();
    TestReplacingKeepsNoSpareCopies();
    TestNumbersFromLongText();
    TestLoopsStayAsCheapAsAscii();
    TestAnyOrderGivesTheSameAnswer();
    TestResultsFromScripts();
    return duetos_host_test::finish_main("test_web_js_string_index");
}
