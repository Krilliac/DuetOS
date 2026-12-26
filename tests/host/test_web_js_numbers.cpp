/*
 * Hosted unit test for the Number type of kernel/web/js: IEEE-754 binary64
 * values and the text ECMA-262 6.1.6.1.20 (Number::toString), 12.9.3 (numeric
 * literals) and 21.1.3 (Number.prototype) ask for.
 *
 * Every row of kCases is `script -> String(completion value)`. The expected
 * texts come from the ECMAScript rules and were checked against V8.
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
    // Shortest text that reads back as the same number.
    {"5e-324", "5e-324"},
    {"1.7976931348623157e308", "1.7976931348623157e+308"},
    {"String(-0)", "0"},
    {"1e21", "1e+21"},
    {"0.1+0.2", "0.30000000000000004"},
    {"0.05", "0.05"},
    {"19.99", "19.99"},
    {"1e10", "10000000000"},
    {"1e20", "100000000000000000000"},
    {"123456789012345680000", "123456789012345680000"},
    {"1e-6", "0.000001"},
    {"1e-7", "1e-7"},
    {"1.5e-7", "1.5e-7"},
    {"-1.25e-9", "-1.25e-9"},
    {"1.2e21", "1.2e+21"},
    {"4.35", "4.35"},
    {"2.2250738585072014e-308", "2.2250738585072014e-308"},
    {"2.225073858507201e-308", "2.225073858507201e-308"},
    {"9007199254740993", "9007199254740992"},
    {"9007199254740991+2", "9007199254740992"},
    {"2**-44", "5.684341886080802e-14"},
    {"1/3", "0.3333333333333333"},
    {"2/3", "0.6666666666666666"},
    {"100/3", "33.333333333333336"},
    {"9.5367431640625e-7", "9.5367431640625e-7"},
    {"1e23", "1e+23"},
    // Two 17-digit texts equally close: the one that ends in an even digit.
    {"1052684.00048828125+','+8196.0015869140625+','+129.050811767578125",
     "1052684.0004882812,8196.001586914062,129.05081176757812"},
    {"4.9406564584124654e-324", "5e-324"},
    {"2.4703282292062327e-324", "0"},
    {"2.4703282292062328e-324", "5e-324"},
    {"1.7976931348623158e308", "1.7976931348623157e+308"},
    {"1.7976931348623159e308", "Infinity"},
    {"1e400", "Infinity"},
    {"1e-400", "0"},
    {"0x1fffffffffffff1", "144115188075855860"},
    {"0xffffffffffffffffff", "4.722366482869645e+21"},
    {"Number('  12.50  ')", "12.5"},
    {"Number('1e1000')", "Infinity"},
    {"Number('.5e1')", "5"},
    {"Number('0x20000000000001')", "9007199254740992"},
    {"Number('0.1e')", "NaN"},
    {"parseFloat('3.14abc')", "3.14"},
    {"parseFloat('1e')", "1"},
    {"parseFloat('1e+x')", "1"},
    {"parseFloat('-.5.5')", "-0.5"},
    {"parseFloat('  -Infinityx')", "-Infinity"},
    {"parseInt('9007199254740993')", "9007199254740992"},
    {"parseInt('1e3')", "1"},
    {"parseInt(1e21)", "1"},
    {"parseInt(0.00000001)", "1"},
    {"parseInt('123456789012345678901234567890')", "1.2345678901234568e+29"},

    // The sign of zero.
    {"1/-0", "-Infinity"},
    {"1/(0*-5)", "-Infinity"},
    {"1/(-4%2)", "-Infinity"},
    {"1/(0/-3)", "-Infinity"},
    {"1/(-0+0)", "Infinity"},
    {"1/(-0-0)", "-Infinity"},
    {"1/Math.round(-0.2)", "-Infinity"},
    {"1/Math.ceil(-0.5)", "-Infinity"},
    {"1/Number('-0')", "-Infinity"},
    {"1/parseFloat('-0')", "-Infinity"},
    {"1/Math.max(-0,0)", "Infinity"},
    {"1/Math.min(0,-0)", "-Infinity"},
    {"(-0===0)+','+Object.is(-0,0)+','+Object.is(-0,-0)", "true,false,true"},
    {"var a=[7]; a[-0]+','+[1,2].slice(-0).length+','+'abc'.charAt(-0)", "7,2,a"},
    {"var a=[]; a[-0]=4; a.length+','+a[0]+','+JSON.stringify([-0])", "1,4,[0]"},

    // Arithmetic.
    {"0.1*3", "0.30000000000000004"},
    {"0.3-0.1", "0.19999999999999998"},
    {"5.5%2", "1.5"},
    {"-5.5%2", "-1.5"},
    {"1e308*10", "Infinity"},
    {"1e17%7", "5"},
    {"1e300%7", "1"},
    {"5%Infinity", "5"},
    {"9007199254740992+1", "9007199254740992"},
    {"9007199254740992*3", "27021597764222976"},
    {"4294967296*4294967296", "18446744073709552000"},
    {"(1e21|0)+','+(4294967297.5|0)+','+(-1.9|0)+','+(1e21>>>0)", "-559939584,1,-1,3735027712"},
    {"16777217.5>16777217", "true"},
    {"9007199254740992<9007199254740994", "true"},
    {"0/0", "NaN"},
    {"Infinity-Infinity", "NaN"},
    {"(-2)**62", "4611686018427388000"},
    {"(-2.5)**2", "6.25"},
    {"(-8)**(1/3)", "NaN"},
    {"0**-1", "Infinity"},
    {"(-0)**-1", "-Infinity"},
    {"(-0)**-2", "Infinity"},
    {"1**Infinity", "NaN"},
    {"2**0.5", "1.4142135623730951"},
    {"10**-2", "0.01"},
    {"10**308", "1e+308"},
    {"2**-1074", "5e-324"},
    {"2**1024", "Infinity"},

    // Times and prices.
    {"new Date(1766275200000+864e5).getTime()", "1766361600000"},
    {"Math.floor(1766345612345/1000)", "1766345612"},
    {"new Date(1766345612345.9).getTime()", "1766345612345"},
    {"new Date(-1.5).getTime()", "-1"},
    {"(1234567.89).toFixed(2)", "1234567.89"},
    {"(1.005).toFixed(2)", "1.00"},
    {"(1.45).toFixed(1)", "1.4"},
    {"(2.5).toFixed(0)", "3"},
    {"(-2.5).toFixed(0)", "-3"},
    {"(0.5).toFixed(0)+','+(1.5).toFixed(0)", "1,2"},
    {"(0.000001).toFixed(7)", "0.0000010"},
    {"(-0.0000001).toFixed(2)", "-0.00"},
    {"(-0).toFixed(2)", "0.00"},
    {"(123.456).toFixed(20)", "123.45600000000000306954"},
    {"(1e21).toFixed(2)", "1e+21"},
    {"(1000000000000000128).toFixed(1)", "1000000000000000128.0"},
    {"(0.1).toFixed(20)", "0.10000000000000000555"},
    {"(123.456).toPrecision(4)+','+(0.000001234).toPrecision(2)+','+(1e-7).toPrecision(3)", "123.5,0.0000012,1.00e-7"},
    {"(123456).toPrecision(2)+','+(0).toPrecision(3)+','+(99.99).toPrecision(3)", "1.2e+5,0.00,100"},
    {"(123456).toExponential(2)+','+(0.00015).toExponential()+','+(0).toExponential(1)", "1.23e+5,1.5e-4,0.0e+0"},

    // Other bases.
    {"(255.5).toString(16)", "ff.8"},
    {"(0.1).toString(2)", "0.0001100110011001100110011001100110011001100110011001101"},
    {"(0.1).toString(3)", "0.0022002200220022002200220022002201"},
    {"(-3.75).toString(2)", "-11.11"},
    {"(1e21).toString(16)", "3635c9adc5dea00000"},
    {"(1e21).toString(7)", "5135235413265003022600000"},
    {"(2**53+2).toString(7)+','+(123456789012345680000).toString(36)", "5350140446150306056,q1ysz911igw00"},
    {"(-1e22).toString(12)+','+(255.5).toString(16)", "-27373a86ba1a195400000,ff.8"},
    {"(0.3).toString(36)+','+(1e-7).toString(36)", "0.asssssssssp,0.000061oezo085tl"},
    {"(1.5e25).toString(5)", "1003411030430000000000000000000000000"},
    {"(2**70+2**20).toString(3)", "101210022122111122111122201121112210000000000"},
    {"(9007199254740991).toString(36)", "2gosa7pa2gv"},

    // Math.
    {"Math.sqrt(2)", "1.4142135623730951"},
    {"Math.sqrt(4)", "2"},
    {"Math.sqrt(-1)", "NaN"},
    {"Math.PI+','+Math.E", "3.141592653589793,2.718281828459045"},
    {"Math.sin(Math.PI)", "1.2246467991473532e-16"},
    {"Math.cos(Math.PI/2)", "6.123233995736766e-17"},
    {"Math.sin(1)+','+Math.cos(1)", "0.8414709848078965,0.5403023058681398"},
    {"Math.sin(1e22)", "-0.8522008497671888"},
    {"Math.tan(1)", "1.5574077246549023"},
    {"Math.sin(1e-300)", "1e-300"},
    {"Math.exp(1)+','+Math.exp(-745.2)+','+Math.exp(710)", "2.718281828459045,0,Infinity"},
    {"Math.log(10)+','+Math.log(0)+','+Math.log(-1)", "2.302585092994046,-Infinity,NaN"},
    {"Math.log2(8)+','+Math.log2(3)+','+Math.log10(1e300)+','+Math.log10(0.001)", "3,1.584962500721156,300,-3"},
    {"Math.cbrt(27)+','+Math.cbrt(-0.001)+','+Math.cbrt(2)", "3,-0.1,1.2599210498948732"},
    {"Math.hypot(3,4)+','+Math.hypot(1e200,1e200)+','+Math.hypot(5e-324,0)", "5,1.414213562373095e+200,5e-324"},
    // The largest exponent has no reciprocal of its own.
    {"Math.hypot(1e308,1e308)+','+Math.hypot(Number.MAX_VALUE)+','+Math.hypot(2**1023,1)",
     "1.4142135623730951e+308,1.7976931348623157e+308,8.98846567431158e+307"},
    {"Math.hypot(Number.MAX_VALUE,Number.MAX_VALUE)+','+Math.hypot(2**1022,2**1022)+','+Math.hypot(-1e308,5e-324)",
     "Infinity,6.355805030768232e+307,1e+308"},
    {"1..toFixed(1)+','+1..toString()+','+(5.+1)+','+[1.,2.]+','+1.e3", "1.0,1,6,1,2,1000"},
    {"'[\\u3000\\u1680 a "
     "b\\u200a\\u202f\\u205f\\n]'.slice(1,-1).trim()+'|'+'\\u2000x\\u200b'.trim().length+'|'+'\\u3000'."
     "trimEnd().length+','+' x '.trimStart()+'|'",
     "a b|2|0,x |"},
    {"parseInt('\\u00a0\\ufeff\\u2003\\v 42px')+','+parseFloat('\\u2028\\u3000 1.5x')", "42,1.5"},
    {"[' 01','-','1.','.5','1e','+1','-01','1e+','0x1','1.e1'].map(t=>{try{return JSON.parse(t)}catch(e){return "
     "e.name[0]}}).join('')+'|'+['0','-0','0.5','10','-1.5e+3','0e1'].map(t=>JSON.parse(t)).join()",
     "SSSSSSSSSS|0,0,0.5,10,-1500,0"},
    {"Math.floor(-0.5)+','+Math.ceil(1e15+0.5)+','+Math.floor(1e300)", "-1,1000000000000001,1e+300"},
    {"Math.round(2.5)+','+Math.round(-2.5)+','+Math.round(0.49999999999999994)", "3,-2,0"},
    {"Math.round(4503599627370495.5)+','+Math.round(1e300)", "4503599627370496,1e+300"},
    {"Math.floor('3.7')+','+Math.max('4',2)+','+Math.abs(null)+','+Math.min(1,NaN)", "3,4,0,NaN"},
    {"Math.floor(NaN)+','+Math.ceil(Infinity)", "NaN,Infinity"},
    {"Math.random()", "0.9999999999999999"},
    {"Math.trunc(-1e300)+','+Math.trunc(1e15+0.5)", "-1e+300,1000000000000000"},
    {"Number.MAX_VALUE+','+Number.MIN_VALUE+','+Number.EPSILON",
     "1.7976931348623157e+308,5e-324,2.220446049250313e-16"},
    {"Number.isInteger(1e300)+','+Number.isInteger(0.5)+','+Number.isSafeInteger(9007199254740992)",
     "true,false,false"},

    // Numbers in other places.
    {"JSON.parse('[0.1,1e3,-0.05]').join()+','+JSON.stringify({a:0.1+0.2})",
     "0.1,1000,-0.05,{\"a\":0.30000000000000004}"},
    {"var o={}; o[0.1]=1; o[1e21]=2; Object.keys(o).join()", "0.1,1e+21"},
    {"var a=[1,2,3,4]; a[1.5*2]+','+a[0.5+0.5]", "4,2"},
    {"'0.1'==0.1", "true"},
    {"0.1+'|'+[0.7]+'|'+`${1.1}`", "0.1|0.7|1.1"},
    {"new Array(2.5*2).length", "5"},
    {"'x'.repeat(0.7*10).length", "7"},
    {"[3,0.5,1.25,-2].sort((a,b)=>a-b).join()", "-2,0.5,1.25,3"},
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
    std::printf("[test_web_js_numbers] %s (%d of %d rows)\n", failures ? "FAIL" : "PASS", total - failures, total);
    return failures ? 1 : 0;
}
