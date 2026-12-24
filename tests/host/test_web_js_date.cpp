/*
 * Hosted unit test for the Date object of kernel/web/js: the constructor
 * (ECMA-262 21.4.2.1), invalid dates, the text forms (21.4.4.35 to 21.4.4.43)
 * and Date.parse of those forms.
 *
 * Every row of kCases is `script -> String(completion value)`. The expected
 * texts are those of V8 with the time zone set to UTC and the locale en-US,
 * which is the one zone and locale this engine has.
 */

#include <cstdio>
#include <cstdlib>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/string.h"
#include "web/js/engine.h"

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64)
{
    std::abort();
}
} // namespace duetos::debug
namespace duetos::core
{
[[noreturn]] void BoundsCheckedFailed(const char*, usize, usize)
{
    std::abort();
}
u64 RandomU64()
{
    return ~0ULL;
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

struct Case
{
    const char* src;
    const char* want;
};

constexpr Case kCases[] = {
    // A Date argument is copied, not converted through text.
    {"new Date(new Date(86400000)).getTime()", "86400000"},
    {"var a=new Date(5), b=new Date(a); b.setTime(9); a.getTime()+','+b.getTime()", "5,9"},
    {"new Date(new Date(NaN)).getTime()", "NaN"},
    // Text that is no date gives an invalid Date, not 1 January 1970.
    {"isNaN(new Date('nope').getTime())", "true"},
    {"'' + new Date('nope')", "Invalid Date"},
    {"String(new Date(NaN))+','+new Date('nope').toString()", "Invalid Date,Invalid Date"},
    {"isNaN(new Date('nope'))+','+(+new Date('x'))", "true,NaN"},
    // Other arguments: ToPrimitive, then text is parsed and the rest is a number.
    {"new Date(undefined).getTime()+','+new Date(null).getTime()+','+new Date(true).getTime()", "NaN,0,1"},
    {"new Date({valueOf(){return 42}}).getTime()+','+new Date([]).getTime()", "42,NaN"},
    {"new Date(8.64e15).getTime()+','+new Date(8.64e15+1).getTime()+','+new Date(-8.64e15).getTime()+','+"
     "new Date(Infinity).getTime()",
     "8640000000000000,NaN,-8640000000000000,NaN"},
    {"new Date(2025, 2, 7).getTime()+','+new Date(2025, NaN).getTime()+','+"
     "new Date(2025, 2, 7, 1, 2, 3, 4).getTime()+','+new Date('2025','2').getTime()",
     "1741305600000,NaN,1741309323004,1740787200000"},
    {"var d=new Date(0); d.setTime(NaN); d.getTime()+','+String(d)", "NaN,Invalid Date"},
    {"(new Date(0).valueOf()===0)+','+(new Date(5)-new Date(2))", "true,3"},
    // An invalid Date in JSON and toISOString.
    {"JSON.stringify({d:new Date(NaN)})+','+new Date(NaN).toJSON()", "{\"d\":null},null"},
    {"var r=''; try { new Date(NaN).toISOString() } catch (e) { r=e.name } r", "RangeError"},
    // Text forms.
    {"new Date(Date.UTC(2025,2,7,15,4,5)).toString()",
     "Fri Mar 07 2025 15:04:05 GMT+0000 (Coordinated Universal Time)"},
    {"new Date(Date.UTC(2025,2,7,15,4,5)).toDateString()", "Fri Mar 07 2025"},
    {"new Date(Date.UTC(2025,2,7,15,4,5)).toTimeString()", "15:04:05 GMT+0000 (Coordinated Universal Time)"},
    {"new Date(Date.UTC(2025,2,7,15,4,5)).toUTCString()", "Fri, 07 Mar 2025 15:04:05 GMT"},
    {"new Date(Date.UTC(2025,2,7,15,4,5)).toLocaleDateString()", "3/7/2025"},
    {"new Date(Date.UTC(2025,2,7,15,4,5)).toLocaleTimeString()", "3:04:05 PM"},
    {"new Date(Date.UTC(2025,2,7,15,4,5)).toLocaleString()", "3/7/2025, 3:04:05 PM"},
    {"new Date(0).toLocaleTimeString()+','+new Date(43200000).toLocaleTimeString()+','+"
     "new Date(46859000).toLocaleTimeString()",
     "12:00:00 AM,12:00:00 PM,1:00:59 PM"},
    {"new Date(Date.UTC(2025,11,31,23,59,59,999)).toLocaleString()+'|'+new Date(-1).toUTCString()",
     "12/31/2025, 11:59:59 PM|Wed, 31 Dec 1969 23:59:59 GMT"},
    {"new Date(0).getTimezoneOffset()+','+new Date(NaN).getTimezoneOffset()", "0,NaN"},
    {"var d=new Date(NaN); [d.toDateString(),d.toTimeString(),d.toUTCString(),d.toLocaleDateString(),"
     "d.toLocaleTimeString(),d.toLocaleString()].join('|')",
     "Invalid Date|Invalid Date|Invalid Date|Invalid Date|Invalid Date|Invalid Date"},
    {"new Date(Date.UTC(20000,0,1)).toUTCString()+'|'+new Date(Date.UTC(-1,0,1)).toDateString()+'|'+"
     "new Date(Date.UTC(99,0,1)).toDateString()",
     "Sat, 01 Jan 20000 00:00:00 GMT|Fri Jan 01 -0001|Fri Jan 01 1999"},
    // Date.parse reads the forms above and the common hand-written ones.
    {"new Date('March 7, 2025').getTime()", "1741305600000"},
    {"Date.parse('Fri, 07 Mar 2025 15:04:05 GMT')", "1741359845000"},
    {"Date.parse('Fri Mar 07 2025 15:04:05 GMT+0000 (Coordinated Universal Time)')", "1741359845000"},
    {"Date.parse('Mar 7 2025 10:00')+','+Date.parse('7 March 2025 10:00:30')+','+Date.parse('march 7 2025')",
     "1741341600000,1741341630000,1741305600000"},
    {"Date.parse('Fri, 07 Mar 2025 15:04:05 +0100')+','+Date.parse('Mar 7 2025 15:04 GMT-0530')+','+"
     "Date.parse('Mar 7, 2025 3:04 PM')+','+Date.parse('Mar 7, 2025 12:04 AM')",
     "1741356245000,1741379640000,1741359840000,1741305840000"},
    {"Date.parse('3/7/2025')+','+Date.parse('12/31/1999 23:59:59')", "1741305600000,946684799000"},
    {"var d=new Date(1741359845000); (Date.parse(d.toString())===d.getTime())+','+"
     "(Date.parse(d.toUTCString())===d.getTime())+','+(Date.parse(d.toISOString())===d.getTime())",
     "true,true,true"},
    {"[Date.parse('nope'),Date.parse(''),Date.parse('March'),Date.parse('Mar 32 2025'),Date.parse('Foo 7 2025'),"
     "Date.parse('Mar 7 2025 25:00'),Date.parse('2025-13-01'),Date.parse('13/1/2025'),"
     "Date.parse('Mar 7 2025 13:00 PM'),Date.parse('(Mar 7 2025')].join()",
     "NaN,NaN,NaN,NaN,NaN,NaN,NaN,NaN,NaN,NaN"},
    // Setters convert every argument and make the date invalid for NaN.
    {"var d=new Date(0); d.setHours('3')+','+d.setHours(4,'5',true,{valueOf(){return 7}})", "10800000,14701007"},
    {"var d=new Date(0); d.setMonth(NaN)+','+d.getTime()+','+d.setDate(5)", "NaN,NaN,NaN"},
    {"['setMonth','setDate','setHours','setMinutes','setSeconds','setMilliseconds','setFullYear','setTime']"
     ".map(n=>{ var d=new Date(0); return d[n]()+'/'+d.getTime() }).join()",
     "NaN/NaN,NaN/NaN,NaN/NaN,NaN/NaN,NaN/NaN,NaN/NaN,NaN/NaN,NaN/NaN"},
    {"['setMonth','setDate','setHours','setMinutes','setSeconds','setMilliseconds','setFullYear']"
     ".map(n=>{ var d=new Date(0); return d[n](2.9) }).join()",
     "5097600000,86400000,7200000,120000,2000,2,-62104060800000"},
    {"['setMonth','setDate','setHours','setMinutes','setSeconds','setMilliseconds','setFullYear']"
     ".map(n=>{ var d=new Date(0); return d[n](1,undefined) }).join()",
     "NaN,0,NaN,NaN,NaN,1,NaN"},
    {"['setMonth','setDate','setHours','setFullYear'].map(n=>new Date(0)[n](Infinity)+','+new "
     "Date(0)[n](1e300)).join()",
     "NaN,NaN,NaN,NaN,NaN,NaN,NaN,NaN"},
    {"var d=new Date(NaN); d.setFullYear(2025)+','+new Date(NaN).setFullYear(2025,2,7)+','+new Date(NaN).setHours(1)",
     "1735689600000,1741305600000,NaN"},
    {"var n=0, d=new Date(NaN), r=''; d.setHours({valueOf(){ n++; return 1 }}); try { d.setDate({valueOf(){ throw 'x' "
     "}}) } catch (e) { r=e } n+r",
     "1x"},
    {"var d=new Date(Date.UTC(2025,0,31)); d.setMonth(1); d.toISOString()", "2025-03-03T00:00:00.000Z"},
    // Years outside 0..9999 in the ISO form, and 24:00.
    {"[8.64e15,-8.64e15,-62198755200000,253402300800000].map(t=>new Date(new Date(t).toISOString()).getTime()).join()",
     "8640000000000000,-8640000000000000,-62198755200000,253402300800000"},
    {"[Date.parse('+002025-03-07T00:00:00Z'),Date.parse('-000000-01-01T00:00:00Z'),Date.parse('+2025-03-07'),"
     "Date.parse('-000001-01-01T00:00:00Z')].join()",
     "1741305600000,NaN,1741305600000,-62198755200000"},
    {"[Date.parse('2025-03-07T24:00:00Z'),Date.parse('2025-03-07T24:00:01Z'),Date.parse('2025-03-07T24:01:00Z'),"
     "Date.parse('2025-03-07T24:00:00.001Z'),Date.parse('2025-03-07T23:59:60Z')].join()",
     "1741392000000,NaN,NaN,NaN,NaN"},
    // Date() without `new` is text, whatever its arguments.
    {"typeof Date()+','+typeof Date(0)+','+(Date(0)===Date(NaN))+','+(Date.parse(Date())>0)+','+typeof new Date()",
     "string,string,true,true,object"},
    // Long and hostile text ends, and is charged to the step budget.
    {"Date.parse('Mar 7 2025 ' + '('.repeat(5000))+','+Date.parse('9'.repeat(400)+' Mar 2025')+','+"
     "Date.parse('Mar 7 ' + '9'.repeat(400))",
     "1741305600000,NaN,NaN"},
};

} // namespace

int main()
{
    int failures = 0;
    for (const Case& c : kCases)
    {
        char out[512] = {};
        char con[64] = {};
        const auto r =
            web::js::JsEvalToString(c.src, static_cast<u32>(core::StrLen(c.src)), out, sizeof(out), con, sizeof(con));
        if (!r || !core::StrEqual(out, c.want))
        {
            std::fprintf(stderr, "FAIL: %s -- got \"%s\" (err %d), want \"%s\"\n", c.src, out,
                         r ? 0 : static_cast<int>(r.error()), c.want);
            ++failures;
        }
    }
    const int total = static_cast<int>(sizeof(kCases) / sizeof(kCases[0]));
    std::printf("[test_web_js_date] %s (%d of %d rows)\n", failures ? "FAIL" : "PASS", total - failures, total);
    return failures ? 1 : 0;
}
