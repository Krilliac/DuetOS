/*
 * Hosted unit test for generators and async functions of kernel/web/js
 * (web/js/coroutine.h): ECMA-262 15.5 (generator functions), 15.8 (async
 * functions), 15.9 (async arrows) and 27.5 (generator objects).
 *
 * A row is `script -> String(completion value)` or `script -> console text`
 * after the end-of-script microtask checkpoint. The expected texts are those
 * of V8, except where a comment says so. The target is built with
 * DUETOS_JS_ARENA_POISON_RELEASE: memory the arena releases is overwritten, so
 * a suspended body that kept a pointer into it shows wrong text.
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
    const char* value;   // String(completion value), or nullptr
    const char* console; // console text without the last newline, or nullptr
};

constexpr Case kCases[] = {
    // ---- beside Map / Set and `s += x` in place ----
    {"var m=new Map([[0.1,1],[16777217,2],[16777216,3],[-0,4],[1e300,5],[NaN,6]]); [m.get(1/10),m.get(16777217),"
     "m.get(16777216),m.get(0),m.get(1e300),m.get(0/0),m.size,1/[...m.keys()][3]].join()",
     "1,2,3,4,5,6,6,Infinity", nullptr},
    {"function* g(){ yield ['a',1]; yield ['b',2] } var m=new Map(g()); var s=new Set(m.keys()); "
     "m.size+','+m.get('b')+','+[...s].join()+','+[...m.entries()].length+','+(typeof g().next)",
     "2,2,a,b,2,function", nullptr},
    {"function* g(){ let t='ab'; t += yield t; const k=t; t += yield t; t += 'z'; return k+'|'+t } var i=g(); "
     "[i.next().value,i.next('c').value,i.next('d').value].join()",
     "ab,abc,abc|abcdz", nullptr},
    {"var s='a'; s+='b'; async function f(){ s += await 1; s += 'x'; console.log(s) } f(); s += 'lost'; s+='too'",
     nullptr, "ab1x"},
    // What a script adds to the shared prototype stays, also in the call that made it.
    {"function* g(){} function f(){ Object.getPrototypeOf(g()).extra={v:'kept'} } f(); var pad=[]; for (var "
     "i=0;i<50;i++) pad.push('x'+i); g().extra.v",
     "kept", nullptr},
    // ---- not constructors ----
    {"var r=[]; for (const f of [function*(){}, async function(){}, async()=>{}, (function*(){}).bind(), "
     "(async function(){}).bind().bind(), {*m(){}}.m, {async m(){}}.m]) { f.prototype={}; try { class A extends f {} "
     "r.push('made') } catch (e) { r.push(e.name) } } r.join()",
     "TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError", nullptr},
    // Nor does a refused one leave the call depth behind.
    {"function* p(){ yield 'inner' } p.prototype={}; var n=0; for (var i=0;i<400;i++) { try { let A = class extends p "
     "{}; (function*(){ new A(); yield 1 })().next() } catch (e) { n++ } } (function f(d){ return d ? f(d-1) : n "
     "})(50)",
     "400", nullptr},
    // ---- generators ----
    {"function* g(){ var x = yield 1; yield x*2 } var i=g(); i.next().value+','+i.next(5).value+','+i.next().done",
     "1,10,true", nullptr},
    {"function* g(){ yield 1; yield 2; return 3 } var a=[]; for (const v of g()) a.push(v); "
     "a.join()+'|'+[...g()].join()+'|'+Array.from(g()).join()",
     "1,2|1,2|1,2", nullptr},
    {"function* g(){ return 7 } var i=g(); var r=i.next(); r.value+','+r.done+','+i.next().value+','+i.next().done",
     "7,true,undefined,true", nullptr},
    {"function* g(){} var i=g(); typeof i.next+','+(i[Symbol.iterator]()===i)+','+JSON.stringify(i.next())",
     "function,true,{\"done\":true}", nullptr},
    {"function* g(a,b){ yield a; yield b; yield arguments.length } [...g(1,2)].join()", "1,2,2", nullptr},
    {"var o={ *items(){ yield this.n; yield this.n+1 }, n:4 }; [...o.items()].join()", "4,5", nullptr},
    {"class C { constructor(){ this.k=3 } *[Symbol.iterator](){ for (let i=0;i<this.k;i++) yield i } static *s(){ "
     "yield 's' } } [...new C()].join()+[...C.s()].join()",
     "0,1,2s", nullptr},
    {"var f=function*(){ yield 1 }; var x=f(); x.next().value+','+x.next().done", "1,true", nullptr},
    {"function* inner(){ yield 'a'; yield 'b' } function* outer(){ yield 1; yield* inner(); yield* [8,9]; yield 2 } "
     "[...outer()].join()",
     "1,a,b,8,9,2", nullptr},
    {"function* g(){ try { yield 1; yield 2 } finally { log.push('f') } } var log=[]; var i=g(); i.next(); var "
     "r=i.return(9); r.value+','+r.done+','+log.join()+','+i.next().done",
     "9,true,f,true", nullptr},
    {"function* g(){ try { yield 1 } catch (e) { yield 'c'+e } yield 'after' } var i=g(); i.next(); "
     "i.throw('X').value+','+i.next().value+','+i.next().done",
     "cX,after,true", nullptr},
    {"function* g(){ yield 1 } var i=g(); var r=''; try { i.throw(new Error('boom')) } catch (e) { r=e.message } "
     "r+','+i.next().done",
     "boom,true", nullptr},
    {"function* g(){ yield 1 } var i=g(); i.next(); var r=''; try { i.throw('t') } catch (e) { r=e } "
     "r+','+i.next().done",
     "t,true", nullptr},
    {"function* g(){ try { yield 1 } catch (e) { log.push('caught') } finally { log.push('fin') } } var log=[]; var "
     "i=g(); i.next(); i.return(5); log.join()",
     "fin", nullptr},
    {"function* g(){ try { yield 1 } finally { yield 'cleanup' } } var i=g(); i.next(); var a=i.return(5); var "
     "b=i.next(); a.value+','+a.done+','+b.value+','+b.done",
     "cleanup,false,5,true", nullptr},
    {"function* g(){ try { yield 1 } finally { return 'override' } } var i=g(); i.next(); var a=i.return(5); "
     "a.value+','+a.done",
     "override,true", nullptr},
    {"function* g(){ var r = yield i.next(); } var i=g(); var r=''; try { i.next() } catch (e) { r=e instanceof "
     "TypeError } r",
     "true", nullptr},
    {"function* g(){ for (var i=0;;i++) yield i } var s=0; for (const v of g()) { if (v>4) break; s+=v } s", "10",
     nullptr},
    {"function* g(){ let n=0; while (true) { const cmd = yield n; if (cmd==='inc') n++; else if (cmd==='stop') return "
     "n } } var i=g(); i.next(); i.next('inc'); i.next('inc'); i.next('stop').value",
     "2", nullptr},
    {"function* g(){ const x = (yield 1) + (yield 2); yield x } var i=g(); i.next(); i.next(10); i.next(20).value",
     "30", nullptr},
    {"function* g(){ yield [yield 1, yield 2] } var i=g(); i.next(); i.next('a'); i.next('b').value.join()", "a,b",
     nullptr},
    {"function* g(){ yield f(yield 1, yield 2) } function f(a,b){ return a+'-'+b } var i=g(); i.next(); i.next('a'); "
     "i.next('b').value",
     "a-b", nullptr},
    {"function* g(){ yield `${yield 1}:${yield 2}` } var i=g(); i.next(); i.next('a'); i.next('b').value", "a:b",
     nullptr},
    {"function* fib(){ let [a,b]=[0,1]; for(;;){ yield a; [a,b]=[b,a+b] } } var out=[]; for (const v of fib()) { if "
     "(out.length>=10) break; out.push(v) } out.join()",
     "0,1,1,2,3,5,8,13,21,34", nullptr},
    {"function* g(){ yield 1; yield 2; yield 3 } var [a,b]=g(); a+','+b", "1,2", nullptr},
    {"function* a(){ yield 1; yield 2 } function* b(){ yield 'x'; yield 'y' } var i=a(), j=b(); "
     "[i.next().value,j.next().value,i.next().value,j.next().value].join()",
     "1,x,2,y", nullptr},
    {"function* g(){ const self = yield; yield self } var i=g(); i.next(); i.next('v').value", "v", nullptr},
    {"function* g(n){ if (n>0) { yield n; yield* g(n-1) } } [...g(5)].join()", "5,4,3,2,1", nullptr},
    {"var yield_=1, async=2, await=3; var o={async:1, await:2, yield:3}; function async1(){ return 'plain' } "
     "async+await+o.async+o.await+o.yield+','+async1()",
     "11,plain", nullptr},
    {"var r=''; try { new (function*(){})() } catch (e) { r=e instanceof TypeError } r", "true", nullptr},
    {"function* g(){ var i=0; try { for(;;) yield i++ } finally { log.push('closed') } } var log=[]; var [a,b]=g(); "
     "a+','+b+','+log.join()",
     "0,1,closed", nullptr},
    {"function* g(){ yield f(1,2,yield 1,4) } function f(a,b,c,d){ return [a,b,c,d].join('') } function h(){ return "
     "arguments[arguments.length-1] } var i=g(); i.next(); h(9,9,9,9,9,i.next('X')).value",
     "12X4", nullptr},
    {"function* g(){ for (let i=0;i<200;i++) { const s='v'+i; yield s } } var n=0, last=''; for (const v of g()) { "
     "n++; last=v; var junk=[v,v+v] } n+','+last",
     "200,v199", nullptr},
    {"function* g(){ let fns=[]; for (let i=0;i<3;i++){ yield; fns.push(()=>i) } yield fns.map(f=>f()).join() } var "
     "i=g(); i.next(); i.next(); i.next(); i.next().value",
     "0,1,2", nullptr},
    {"function* g(){ var o={a:[1,2,{k:'deep'}]}; var s='str'+1; yield 0; yield o.a[2].k+s } var i=g(); i.next(); var "
     "pad=[]; for (var k=0;k<200;k++) pad.push({k:'p'+k}); i.next().value",
     "deepstr1", nullptr},
    {"var made=0; function* g(){ yield made++ } for (var k=0;k<500;k++) { var it=g(); it.next() } made", "500",
     nullptr},
    {"function* g(){ var x = yield* [1,2]; yield typeof x } [...g()].join()", "1,2,undefined", nullptr},
    {"function* g(){ yield 1 } var i=g(); i.next(); i.next(); var r=i.return(4); r.value+','+r.done+','+i.next().done",
     "4,true,true", nullptr},
    {"function* g(){ yield 1 } var i=g(); var r=i.return(4); r.value+','+r.done+','+i.next().done", "4,true,true",
     nullptr},
    {"function* g(){ label: for (var a=0;a<3;a++) { for (var b=0;b<3;b++) { if (b==1) continue label; if (a==2) break "
     "label; yield a+''+b } } } [...g()].join()",
     "00,10", nullptr},
    {"class C { *[Symbol.iterator](){ yield 5 } } Array.from(new C()).join()", "5", nullptr},
    {"function* g(){ switch (yield 1) { case 'a': yield 'A'; break; default: yield 'D' } do { yield 'w' } while (yield "
     "'c') } var i=g(); i.next(); [i.next('a').value,i.next().value,i.next().value,i.next(false).done].join()",
     "A,w,c,true", nullptr},
    // `yield*` hands next(v), throw(e) and return(v) to the inner iterator and
    // evaluates to what that one returned.
    {"function* a(){ const x = yield 1; return x+'!' } function* b(){ const r = yield* a(); yield 'got '+r } var "
     "i=b(); "
     "i.next(); i.next('v').value+','+i.next().done",
     "got v!,true", nullptr},
    {"function* a(){ try { yield 1 } catch (e) { yield 'in '+e } return 'r' } function* b(){ yield (yield* a()) } var "
     "i=b(); i.next(); [i.throw('T').value, i.next().value, i.next().done].join()",
     "in T,r,true", nullptr},
    {"function* a(){ try { yield 1; yield 2 } finally { log.push('a') } } function* b(){ try { yield* a() } finally { "
     "log.push('b') } } var log=[]; var i=b(); i.next(); var r=i.return(7); [r.value,r.done,log.join('')].join()",
     "7,true,ab", nullptr},
    {"function* a(){ try { yield 1 } finally { yield 'wait' } } function* b(){ yield* a(); yield 'on' } var "
     "i=b(); i.next(); var r=i.return(7), q=i.next(); [r.value,r.done,q.value,q.done].join()",
     "wait,false,on,false", nullptr},
    {"function* b(){ try { yield* [1,2] } catch (e) { yield e instanceof TypeError } } var i=b(); i.next(); "
     "i.throw('x').value",
     "true", nullptr},
    {"var seen=[]; var it={ [Symbol.iterator](){ return this }, next(v){ seen.push(v); return { value: seen.length, "
     "done: seen.length>2 } } }; function* b(){ return yield* it } var i=b(); i.next('lost'); i.next('p'); var "
     "r=i.next('q'); [r.value,r.done,typeof seen[0],seen[1],seen[2]].join()",
     "3,true,undefined,p,q", nullptr},
    {"var it={ [Symbol.iterator](){ return this }, next(){ return { value: 1, done: false } }, return(){ return 5 } }; "
     "function* b(){ yield* it } var i=b(); i.next(); var r=''; try { i.return(1) } catch (e) { r=e instanceof "
     "TypeError } r",
     "true", nullptr},
    {"function* g(){ yield 1 } var a=g(), b=g(); var r=''; try { a.next.call({}) } catch (e) { r=e instanceof "
     "TypeError } (a.next===b.next)+','+r+','+a.next.call(b).value+','+b.next().done",
     "true,true,1,true", nullptr},
    // One generator that is stepped inside a function which returns.
    {"function* g(){ var s='a'; for (;;) { s += 'b'; yield s } } var i=g(); function step(){ var pad=['x','y']; return "
     "i.next().value } var r; for (let k=0;k<50;k++) r=step(); r.length",
     "51", nullptr},
    {"function first(){ function* g(){ const o={k:'v'+1}; yield o; yield o.k } var i=g(); i.next(); return "
     "i.next().value } var n=0; for (let k=0;k<2000;k++) n+=first().length; n",
     "4000", nullptr},
    // A yield as large as the frame allows: many open frames and arguments.
    {"function* g(){ yield [1,[2,[3,[4,[5,f(6,f(7,f(8,yield 'x')))]]]]].join() } function f(a,b){ return a+b } var "
     "i=g(); i.next(); i.next(9).value",
     "1,2,3,4,5,30", nullptr},
    // ---- async functions ----
    {"async function f(){ try { await Promise.reject('e') } catch(e){ return e+'!' } } f().then(v=>console.log(v))",
     nullptr, "e!"},
    {"async function f(){ return 1 } var p=f(); console.log(p instanceof Promise); p.then(v=>console.log(v)); "
     "console.log('sync')",
     nullptr, "true\nsync\n1"},
    {"async function f(){ console.log('a'); await null; console.log('c') } f(); console.log('b')", nullptr, "a\nb\nc"},
    {"async function f(){ const a = await 1; const b = await Promise.resolve(2); return a+b } "
     "f().then(v=>console.log(v))",
     nullptr, "3"},
    {"async function f(){ throw new Error('bad') } f().catch(e=>console.log('caught '+e.message))", nullptr,
     "caught bad"},
    {"async function f(){ await Promise.reject(new Error('r')) } f().then(()=>console.log('no'), e=>console.log('rej "
     "'+e.message))",
     nullptr, "rej r"},
    {"const g = async x => x*2; g(21).then(v=>console.log(v)); const h = async (a,b) => { return a + await b }; "
     "h(1,Promise.resolve(2)).then(v=>console.log(v))",
     nullptr, "42\n3"},
    {"var o={ async m(){ return await this.v }, v:7 }; o.m().then(v=>console.log(v))", nullptr, "7"},
    {"class C { async load(){ this.x = await 5; return this } static async make(){ return await new C().load() } } "
     "C.make().then(c=>console.log(c.x))",
     nullptr, "5"},
    {"async function f(){ let s=0; for (let i=0;i<5;i++) s += await i; return s } f().then(v=>console.log(v))", nullptr,
     "10"},
    {"async function a(){ return await b() + 1 } async function b(){ return await c() + 1 } async function c(){ return "
     "1 } a().then(v=>console.log(v))",
     nullptr, "3"},
    {"async function f(){ try { await g() } finally { console.log('fin') } } async function g(){ throw 'x' } "
     "f().catch(e=>console.log('out '+e))",
     nullptr, "fin\nout x"},
    {"async function f(){ const r = await Promise.all([1, Promise.resolve(2), (async()=>3)()]); return r.join() } "
     "f().then(v=>console.log(v))",
     nullptr, "1,2,3"},
    {"async function f(){ await { then(res){ res('thenable') } } } f().then(v=>console.log('done '+v)); (async()=>{ "
     "console.log(await { then(res){ res('T') } }) })()",
     nullptr, "T\ndone undefined"},
    {"async function f(){ await { get then(){ throw 'getter' } } } f().catch(e=>console.log('c '+e))", nullptr,
     "c getter"},
    {"async function f(){ console.log(1); await undefined; console.log(3); await undefined; console.log(5) } f(); "
     "Promise.resolve().then(()=>console.log(4)); console.log(2)",
     nullptr, "1\n2\n3\n4\n5"},
    {"var btn={ addEventListener(t,cb){ this.cb=cb } }; btn.addEventListener('click', async e => { const v = await "
     "Promise.resolve(e.k); console.log('clicked '+v) }); btn.cb({k:9})",
     nullptr, "clicked 9"},
    {"async function f(){ return (await 1) + (await 2) * (await 3) } f().then(v=>console.log(v))", nullptr, "7"},
    {"async function f(x){ return x ? await 'yes' : await 'no' } f(1).then(console.log); f(0).then(console.log)",
     nullptr, "yes\nno"},
    {"async function f(){ const [a,b] = await Promise.all([g(1), g(2)]); return a+b } async function g(x){ await null; "
     "return x*10 } f().then(v=>console.log(v))",
     nullptr, "30"},
    {"(async function(){ console.log('iife ' + await 'x') })()", nullptr, "iife x"},
    {"async function f(){ await null; throw 'late' } f().then(null, e=>console.log('late '+e))", nullptr, "late late"},
    {"async function f(){ for (const p of [Promise.resolve('a'), 'b']) console.log(await p) } f()", nullptr, "a\nb"},
    {"async function f(){ return g() } async function g(){ await null; return 'nested' } f().then(v=>console.log(v))",
     nullptr, "nested"},
    {"var await = 5; var async = 2; console.log(await + async); function g(){ var await = 1; return await } "
     "console.log(g())",
     nullptr, "7\n1"},
    {"async function f(){ var r=''; try { new f() } catch (e) { r = e instanceof TypeError } console.log(r) } f()",
     nullptr, "true"},
    {"async function f(){ let acc=[]; for (let i=0;i<300;i++){ const o={i, s:'x'+i}; await null; acc.push(o.s) } "
     "return acc.length+acc[299] } f().then(v=>console.log(v))",
     nullptr, "300x299"},
    {"async function d(n){ return n ? 1 + await d(n-1) : 0 } d(20).then(v=>console.log(v))", nullptr, "20"},
    {"function sleep(v){ return new Promise(res=>res(v)) } async function f(){ const a=await sleep(1); const b=await "
     "sleep(a+1); try { await sleep(Promise.reject('no')) } catch (e) { return a+b+e } } f().then(v=>console.log(v))",
     nullptr, "3no"},
    {"async function f(){ await null; return g() } function* g(){ yield 'gen in async' } "
     "f().then(i=>console.log(i.next().value))",
     nullptr, "gen in async"},
    {"var o={ v:1, async a(){ return this.v }, b: async function(){ return this.v+1 }, c: async () => 3 }; "
     "Promise.all([o.a(),o.b(),o.c()]).then(r=>console.log(r.join()))",
     nullptr, "1,2,3"},
    {"async function f(){ class A { get=1; async=2; await(){ return 3 } } const a=new A(); return "
     "a.get+a.async+a.await() } f().then(v=>console.log(v))",
     nullptr, "6"},
    {"var o={ get async(){ return 'g' }, async get(){ return 'ag' } }; console.log(o.async); "
     "o.get().then(v=>console.log(v))",
     nullptr, "g\nag"},
    // More calls inside each other than the engine runs (kMaxNativeReentry):
    // a RangeError the script can catch. V8 prints 200 here.
    {"async function d(n){ return n ? 1 + await d(n-1) : 0 } "
     "d(200).then(v=>console.log(v), e=>console.log(e instanceof RangeError))",
     nullptr, "true"},
};

// Scripts that must fail as a whole, with the engine left intact.
struct FailCase
{
    const char* src;
    core::ErrorCode want;
};
constexpr FailCase kFailCases[] = {
    // An endless generator is stopped by the step budget; a step that keeps
    // nothing costs no memory. Collecting its values runs out of memory.
    {"function* g(){ for(;;) yield 1 } for (const v of g()) {}", core::ErrorCode::Timeout},
    {"function* g(){ for(;;) yield 1 } [...g()].length", core::ErrorCode::OutOfMemory},
    // Memory of the page runs out while bodies are suspended.
    {"function* g(){ for(;;) yield 'x'.repeat(4000) } var a=[]; for (const v of g()) a.push(v)",
     core::ErrorCode::OutOfMemory},
    {"var all=[]; async function f(){ await new Promise(function(){}) } for(;;) all.push(f())",
     core::ErrorCode::OutOfMemory},
    // Not parsed: the whole script is refused.
    {"async function* g(){}", core::ErrorCode::InvalidArgument},
    {"function f(){ yield 1 }", core::ErrorCode::InvalidArgument},
    {"function f(){ await x }", core::ErrorCode::InvalidArgument},
    {"function* g(){ yield* }", core::ErrorCode::InvalidArgument},
    {"class C { async constructor(){} }", core::ErrorCode::InvalidArgument},
    {"class C { async get x(){} }", core::ErrorCode::InvalidArgument},
    {"class C { *set x(v){} }", core::ErrorCode::InvalidArgument},
    {"async function f(){ class A { x = await 1 } }", core::ErrorCode::InvalidArgument},
    {"function* g(){ class A { x = yield 1 } }", core::ErrorCode::InvalidArgument},
    {"async function f(){ () => await 1 }", core::ErrorCode::InvalidArgument},
    {"var o = { async get x(){} }", core::ErrorCode::InvalidArgument},
};

} // namespace

int main()
{
    int failures = 0;
    static char out[1024];
    static char con[8192];
    for (const Case& c : kCases)
    {
        out[0] = con[0] = 0;
        const auto r =
            web::js::JsEvalToString(c.src, static_cast<u32>(core::StrLen(c.src)), out, sizeof(out), con, sizeof(con));
        const u64 conLen = core::StrLen(con);
        if (conLen != 0 && con[conLen - 1] == '\n')
            con[conLen - 1] = 0;
        const char* got = c.value ? out : con;
        const char* want = c.value ? c.value : c.console;
        if (!r || !core::StrEqual(got, want))
        {
            std::fprintf(stderr, "FAIL: %s -- got \"%s\" (err %d), want \"%s\"\n", c.src, got,
                         r ? 0 : static_cast<int>(r.error()), want);
            ++failures;
        }
    }
    for (const FailCase& c : kFailCases)
    {
        out[0] = con[0] = 0;
        const auto r =
            web::js::JsEvalToString(c.src, static_cast<u32>(core::StrLen(c.src)), out, sizeof(out), con, sizeof(con));
        if (r || r.error() != c.want)
        {
            std::fprintf(stderr, "FAIL: %s -- got \"%s\" (err %d), want err %d\n", c.src, out,
                         r ? 0 : static_cast<int>(r.error()), static_cast<int>(c.want));
            ++failures;
        }
    }
    // Every allocation in turn is the one that fails: the arena grows in small
    // steps until the script fits. Anything but OutOfMemory or the right answer
    // is a defect (and a stale pointer is a sanitizer report).
    const char* sweep = "function* g(a){ const r = yield* h(a); yield [r, yield 'x'] } function* h(a){ try { yield a } "
                        "finally { yield 'f' } } async function f(){ for (const v of g('p')) { await v } try { await "
                        "Promise.reject('e') } catch (e) { return e } } f().then(v=>console.log(v)); [...g(1)].length";
    alignas(16) static u8 arena[512 * 1024];
    u32 refused = 0;
    u32 passed = 0;
    for (u32 cap = 1024; cap <= sizeof(arena) && passed < 4; cap += 240)
    {
        web::js::JsValue v{};
        const auto r = web::js::JsEval(sweep, static_cast<u32>(core::StrLen(sweep)), &v, con, sizeof(con),
                                       web::js::EvalConfig{}, arena, cap);
        const bool right = r && v.IsNumber() && v.as.num.ival == 4 && core::StrEqual(con, "e\n");
        passed += right ? 1u : 0u;
        refused += !r ? 1u : 0u;
        // The parser reports its own shortage of memory as a refused script.
        if (!right &&
            (r || (r.error() != core::ErrorCode::OutOfMemory && r.error() != core::ErrorCode::InvalidArgument)))
        {
            std::fprintf(stderr, "FAIL: arena of %u bytes: err %d, console \"%s\"\n", cap,
                         r ? 0 : static_cast<int>(r.error()), con);
            ++failures;
            break;
        }
    }
    if (passed != 4 || refused < 100)
    {
        std::fprintf(stderr, "FAIL: arena sweep: %u passed, %u refused\n", passed, refused);
        ++failures;
    }
    // The engine still works after every failure above.
    const char* after = "function* g(){ yield 'ok' } g().next().value";
    out[0] = 0;
    const auto last =
        web::js::JsEvalToString(after, static_cast<u32>(core::StrLen(after)), out, sizeof(out), con, sizeof(con));
    if (!last || !core::StrEqual(out, "ok"))
    {
        std::fprintf(stderr, "FAIL: engine unusable after the failing scripts\n");
        ++failures;
    }
    const int total =
        static_cast<int>(sizeof(kCases) / sizeof(kCases[0]) + sizeof(kFailCases) / sizeof(kFailCases[0])) + 1;
    std::printf("[test_web_js_coroutines] %s (%d of %d rows)\n", failures ? "FAIL" : "PASS", total - failures, total);
    return failures ? 1 : 0;
}
