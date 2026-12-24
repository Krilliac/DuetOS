#include "web/js/ast.h"

#include "web/js/arena.h"
#include "web/js/interp.h"
#include "web/js/lexer.h"
// SEC-007: the native kstack-arena geometry + the shared JS stack-guard
// margin, reused so the parser's recursion bails (graceful parse error)
// before it can smash the slot's guard page and panic the kernel.
#include "mm/frame_allocator.h"
#include "mm/kstack.h"
#include "util/string.h"
#include "web/js/engine.h"
#include "web/stack_guard.h"

/*
 * DuetOS — kernel/web/js: precedence-climbing (Pratt) parser.
 *
 * Consumes the TokenStream and builds the AST. Binary operators use a
 * binding-power table; unary/primary expressions are handled directly.
 * Statements are parsed by leading-keyword dispatch. ASI-lite: a
 * missing semicolon is tolerated when the next token starts on a new
 * line, before `}`, or at EOF.
 *
 * do-while and switch have no AST node or interpreter frame of their
 * own: the parser LOWERS them onto For / If / Block / VarDecl (see
 * "Statement lowering" below). for-of / for-in are real ForOf / ForIn
 * nodes run by interpreter frames (iterator protocol, inherited
 * enumerable keys).
 *
 * Destructuring (array / object patterns, defaults, rest, nesting) in
 * declarations, parameters, catch bindings, for-in/of heads and plain
 * assignment is LOWERED here into ordinary declarations / assignments
 * over hidden `%`-prefixed temporaries plus three hidden natives
 * (%iterToArray, %reqObj, %objRest, %toKey -- builtins.cpp). An
 * assignment pattern in expression position becomes an immediately
 * invoked arrow `((%v) => { ...; return %v; })(rhs)` so its temps get a
 * scope. Default / rest parameters are lowered into a body prologue;
 * the rest parameter itself is an Ast::Spread parameter bound by the
 * interpreter.
 *
 * Also supported: labels with labelled break/continue, classes
 * (constructor, methods, static members, getters/setters, fields,
 * extends/super), object-literal getters/setters/spread/__proto__,
 * spread in calls and array literals, array holes, multi-declarator
 * `let a, b`, the comma operator, `in` / `instanceof` / `void` /
 * `delete`, and tagged templates. Hidden names begin with '%', which
 * the lexer never produces in an identifier, so scripts cannot reach
 * them.
 *
 * `async`, `await` and `yield` are ordinary identifiers except where the
 * grammar makes them keywords: `async` before `function`, an arrow or a
 * method name, `await` inside an async function, `yield` inside a generator.
 *
 * GAP: async generators (`async function*`), `for await`, top-level `await`,
 * private `#names`, static blocks,
 * `new.target`, `super` in OBJECT-literal methods (`super` works in
 * class bodies only), and multiple labels on one loop (`a: b: for`
 * -- only the innermost label binds to the loop). A derived-class
 * instance is allocated before the constructor body runs, so touching
 * `this` before `super()` (or calling `super()` twice) is not the
 * spec's ReferenceError.
 */

namespace duetos::web::js
{

namespace
{

// What a bare `continue` binds to at the current parse position. Inside a
// lowered switch (which is a single-pass For under the hood) a `continue`
// must NOT bind to that For, so it is rewritten -- see MakeContinue.
inline constexpr u8 kContNone = 0;   // function / program level
inline constexpr u8 kContLoop = 1;   // innermost breakable is a real loop
inline constexpr u8 kContSwitch = 2; // innermost breakable is a lowered switch

// A function expression's own name while its body is parsed, innermost first.
struct SelfName
{
    const char* name;
    u32 len;
    bool used;
    SelfName* outer;
};

struct Parser
{
    const Token* t;
    u32 n;
    u32 pos;
    Arena& arena;
    bool ok;
    const char* err;
    u32 errLine;
    u32 parseDepth; // SEC-007: recursion-depth backstop for boot-context stacks

    // Statement-lowering state (see "Statement lowering" below).
    u8 contCtx = kContNone;           // kCont* for the current position
    bool swContUsed = false;          // innermost switch lowered a `continue`
    const char* swContName = nullptr; // that switch's hidden continue-flag name
    u32 swContNameLen = 0;
    u32 switchDepth = 0; // lexical switch nesting; uniquifies swContName

    // The expression most recently closed by `)`: `(-2) ** 2` is legal and
    // `-2 ** 2` is not, but both parse to the same node.
    const AstNode* parenExpr = nullptr;

    // See AstNode::fnUses. Noted per consumed token, so every form of a
    // reference counts (`{arguments}`, a default value, a pattern).
    bool argumentsUsed = false;
    SelfName* selfNames = nullptr;

    // The function being parsed is a generator / is async: `yield` / `await`
    // are operators in its body (not in functions nested in it).
    bool inGenerator = false;
    bool inAsync = false;

    u32 tmpCounter = 0; // uniquifies hidden %t<N> temporaries
    bool noIn = false;  // for-statement init: `in` is not a binary operator

    // Label stack for validating labelled break/continue. Function bodies
    // start a new frame at labelBase (labels never cross functions).
    static constexpr u32 kMaxLabels = 32;
    const char* labelNames[kMaxLabels] = {};
    u32 labelLens[kMaxLabels] = {};
    u32 labelCount = 0;
    u32 labelBase = 0;

    const Token& Cur() const { return t[pos < n ? pos : n - 1]; }
    const Token& Peek(u32 o = 1) const
    {
        u32 i = pos + o;
        return t[i < n ? i : n - 1];
    }
    Tok Kind() const { return Cur().kind; }
    bool Is(Tok k) const { return Kind() == k; }
    bool AtEnd() const { return Kind() == Tok::Eof; }

    void Fail(const char* m)
    {
        if (ok)
        {
            ok = false;
            err = m;
            errLine = Cur().line;
        }
    }

    const Token& Adv()
    {
        const Token& tk = t[pos < n ? pos++ : n - 1];
        if (tk.kind == Tok::Ident)
            NoteName(tk);
        return tk;
    }

    void NoteName(const Token& tk)
    {
        const auto is = [&tk](const char* name, u32 len)
        {
            if (tk.len != len)
                return false;
            for (u32 i = 0; i < len; ++i)
                if (tk.start[i] != name[i])
                    return false;
            return true;
        };
        argumentsUsed = argumentsUsed || is("arguments", 9);
        for (SelfName* s = selfNames; s; s = s->outer)
            s->used = s->used || is(s->name, s->len);
    }

    bool Accept(Tok k)
    {
        if (Is(k))
        {
            Adv();
            return true;
        }
        return false;
    }

    bool Expect(Tok k, const char* m)
    {
        if (Is(k))
        {
            Adv();
            return true;
        }
        Fail(m);
        return false;
    }

    AstNode* Node(Ast kind)
    {
        AstNode* n2 = arena.New<AstNode>();
        if (!n2)
        {
            Fail("out of memory");
            return nullptr;
        }
        n2->kind = kind;
        n2->line = Cur().line;
        return n2;
    }
};

// SEC-007: parser stack-overflow guard. The parser recurses on the native
// C++ stack along two paths whose per-level byte cost differs ~10x the
// expression chain (ParsePrimary -> ParseUnary -> ... -> ParseExpr) and the
// statement-brace chain (ParseStatement -> ParseBlock, whose frame carries a
// 2 KiB AstNode* tmp[256]). A single logical-depth cap calibrated to one path
// either rejects legitimate input or overflows the other, so the real guard
// measures ACTUAL native stack consumption against the kstack-arena guard
// page identical to CallFunction in interp.cpp and is immune to that
// skew. parseDepth is only a coarse backstop for boot-context (non-arena)
// stacks, where the frame-address range check below is false.
struct ParseRecurseGuard
{
    Parser& p;
    explicit ParseRecurseGuard(Parser& pp) : p(pp) { p.parseDepth++; }
    ~ParseRecurseGuard() { p.parseDepth--; }
};

// Returns true (recording a graceful parse error via p.Fail) when the current
// frame is within kJsStackGuardMargin of this thread's stack guard page, or
// when the coarse depth backstop is exceeded. Callers MUST bail to nullptr.
bool ParseStackExhausted(Parser& p)
{
    if (duetos::web::WebStackExhausted(kJsStackGuardMargin))
    {
        p.Fail("parse nesting too deep (stack guard)");
        return true;
    }
    if (p.parseDepth >= kMaxParseDepth)
    {
        p.Fail("parse nesting too deep");
        return true;
    }
    return false;
}

// ES5+ IdentifierName: ordinary identifier or any keyword token, valid as a
// property name after `.` or as an object-literal property / method key.
bool IsIdentName(Tok k)
{
    return k == Tok::Ident ||
           (static_cast<u8>(k) >= static_cast<u8>(Tok::KwVar) && static_cast<u8>(k) <= static_cast<u8>(Tok::KwDefault));
}

// Growable, arena-spilling list of trivially-copyable items. Starts in a
// small inline buffer and doubles into the arena when full, so statement
// lists / literals / argument lists have no fixed element cap.
template <typename T, u32 N> struct ArenaVec
{
    T inl[N]{};
    T* data = inl;
    u32 n = 0;
    u32 cap = N;

    bool Push(Parser& p, const T& v)
    {
        if (n == cap)
        {
            T* nd = p.arena.NewArray<T>(static_cast<u64>(cap) * 2u);
            if (!nd)
            {
                p.Fail("out of memory");
                return false;
            }
            for (u32 i = 0; i < n; ++i)
                nd[i] = data[i];
            data = nd;
            cap *= 2u;
        }
        data[n++] = v;
        return true;
    }

    // Exact-size arena copy (nullptr when empty).
    T* Finish(Parser& p) const
    {
        if (n == 0)
            return nullptr;
        T* out = p.arena.NewArray<T>(n);
        if (!out)
        {
            p.Fail("out of memory");
            return nullptr;
        }
        for (u32 i = 0; i < n; ++i)
            out[i] = data[i];
        return out;
    }
};

using NodeVec = ArenaVec<AstNode*, 16>;

// RAII: clear / restore the for-init `noIn` flag inside brackets.
struct NoInScope
{
    Parser& p;
    bool saved;
    NoInScope(Parser& pp, bool v) : p(pp), saved(pp.noIn) { p.noIn = v; }
    ~NoInScope() { p.noIn = saved; }
    NoInScope(const NoInScope&) = delete;
    NoInScope& operator=(const NoInScope&) = delete;
};

// RAII: whether `yield` / `await` are operators, for one function's parameters
// and body (kFnIs* bits).
struct FnKindScope
{
    Parser& p;
    bool savedGenerator;
    bool savedAsync;
    FnKindScope(Parser& pp, u8 fnBits) : p(pp), savedGenerator(pp.inGenerator), savedAsync(pp.inAsync)
    {
        p.inGenerator = (fnBits & kFnIsGenerator) != 0;
        p.inAsync = (fnBits & kFnIsAsync) != 0;
    }
    ~FnKindScope()
    {
        p.inGenerator = savedGenerator;
        p.inAsync = savedAsync;
    }
    FnKindScope(const FnKindScope&) = delete;
    FnKindScope& operator=(const FnKindScope&) = delete;
};

// RAII: a function body starts a fresh label frame.
struct LabelFrame
{
    Parser& p;
    u32 savedBase;
    u32 savedCount;
    explicit LabelFrame(Parser& pp) : p(pp), savedBase(pp.labelBase), savedCount(pp.labelCount)
    {
        p.labelBase = p.labelCount;
    }
    ~LabelFrame()
    {
        p.labelBase = savedBase;
        p.labelCount = savedCount;
    }
    LabelFrame(const LabelFrame&) = delete;
    LabelFrame& operator=(const LabelFrame&) = delete;
};

bool LabelKnown(const Parser& p, const char* name, u32 len)
{
    for (u32 i = p.labelBase; i < p.labelCount; ++i)
    {
        if (p.labelLens[i] != len)
            continue;
        bool eq = true;
        for (u32 k = 0; k < len; ++k)
            if (p.labelNames[i][k] != name[k])
            {
                eq = false;
                break;
            }
        if (eq)
            return true;
    }
    return false;
}

// Forward decls.
AstNode* ParseExpr(Parser& p);
AstNode* ParseAssign(Parser& p);
AstNode* ParseStatement(Parser& p);
AstNode* ParseBlock(Parser& p);

// ---------------------------------------------------------------------------
// Statement lowering.
//
// do-while, switch, for-of and for-in are rewritten by the parser onto the
// node kinds the interpreter already executes (For / If / Block / VarDecl /
// Assign), so they need no interpreter frame of their own. The hidden
// bindings the rewrites introduce all have names starting with '%', which
// the lexer can never produce as an identifier: script code can neither
// collide with them nor reach them.
// ---------------------------------------------------------------------------

// RAII: set the `continue` binding context for a loop / function body and
// restore the previous one on scope exit.
struct ContCtxScope
{
    Parser& p;
    u8 saved;
    ContCtxScope(Parser& pp, u8 ctx) : p(pp), saved(pp.contCtx) { p.contCtx = ctx; }
    ~ContCtxScope() { p.contCtx = saved; }
    ContCtxScope(const ContCtxScope&) = delete;
    ContCtxScope& operator=(const ContCtxScope&) = delete;
};

// Synthetic-node builders. Each returns nullptr (with p.Fail already
// recorded by p.Node) on arena exhaustion; a null child is tolerated because
// the whole parse is then discarded via p.ok.
AstNode* MkIdent(Parser& p, const char* name, u32 len)
{
    AstNode* n = p.Node(Ast::Ident);
    if (n)
    {
        n->str = name;
        n->strLen = len;
    }
    return n;
}

AstNode* MkInt(Parser& p, i64 v)
{
    AstNode* n = p.Node(Ast::NumberLit);
    if (n)
    {
        n->numIsInt = true;
        n->numI = v;
    }
    return n;
}

AstNode* MkBool(Parser& p, bool v)
{
    AstNode* n = p.Node(Ast::BoolLit);
    if (n)
        n->boolVal = v;
    return n;
}

AstNode* MkStr(Parser& p, const char* text, u32 len)
{
    AstNode* n = p.Node(Ast::StringLit);
    if (n)
    {
        n->str = text;
        n->strLen = len;
    }
    return n;
}

// Binary / Logical / Index / Assign: `kind` picks the node, `op` its operator.
AstNode* MkPair(Parser& p, Ast kind, Op op, AstNode* a, AstNode* b)
{
    AstNode* n = p.Node(kind);
    if (n)
    {
        n->op = op;
        n->a = a;
        n->b = b;
    }
    return n;
}

AstNode* MkMember(Parser& p, AstNode* obj, const char* name, u32 len)
{
    AstNode* n = p.Node(Ast::Member);
    if (n)
    {
        n->a = obj;
        n->str = name;
        n->strLen = len;
    }
    return n;
}

AstNode* MkExprStmt(Parser& p, AstNode* e)
{
    AstNode* n = p.Node(Ast::ExprStmt);
    if (n)
        n->a = e;
    return n;
}

// `name = value;`
AstNode* MkAssignStmt(Parser& p, const char* name, u32 len, AstNode* value)
{
    return MkExprStmt(p, MkPair(p, Ast::Assign, Op::AssignPlain, MkIdent(p, name, len), value));
}

// `var|let|const name = init;` (declKind 0/1/2 as in AstNode::declKind).
AstNode* MkDecl(Parser& p, u8 declKind, const char* name, u32 len, AstNode* init)
{
    AstNode* n = p.Node(Ast::VarDecl);
    if (n)
    {
        n->declKind = declKind;
        n->str = name;
        n->strLen = len;
        n->a = init;
    }
    return n;
}

AstNode* MkIf(Parser& p, AstNode* cond, AstNode* thenS)
{
    AstNode* n = p.Node(Ast::If);
    if (n)
    {
        n->a = cond;
        n->b = thenS;
    }
    return n;
}

// A Block holding a copy of stmts[0..count).
AstNode* MkBlock(Parser& p, AstNode* const* stmts, u32 count)
{
    AstNode* blk = p.Node(Ast::Block);
    if (!blk)
        return nullptr;
    if (count)
    {
        blk->kids = p.arena.NewArray<AstNode*>(count);
        if (!blk->kids)
        {
            p.Fail("out of memory");
            return nullptr;
        }
        for (u32 i = 0; i < count; ++i)
            blk->kids[i] = stmts[i];
    }
    blk->kidCount = count;
    return blk;
}

// `continue;`. Inside a lowered switch the nearest For is the switch itself,
// so a real Continue would re-run the switch. Instead raise the switch's
// hidden flag and break out of it; ParseSwitch re-issues the continue right
// after the switch, in the enclosing context.
AstNode* MakeContinue(Parser& p)
{
    if (p.contCtx != kContSwitch)
        return p.Node(Ast::Continue);
    p.swContUsed = true;
    AstNode* kids[2];
    kids[0] = MkAssignStmt(p, p.swContName, p.swContNameLen, MkBool(p, true));
    kids[1] = p.Node(Ast::Break);
    return MkBlock(p, kids, 2);
}

// ---------------------------------------------------------------------------
// More synthetic-node builders (destructuring / parameter / class lowering).
// ---------------------------------------------------------------------------

// A fresh hidden temporary name "%t<N>" (unique per parse).
const char* MkTmpName(Parser& p, u32& outLen)
{
    char* buf = static_cast<char*>(p.arena.Alloc(16, 1));
    if (!buf)
    {
        p.Fail("out of memory");
        outLen = 0;
        return "%t";
    }
    u32 n = 0;
    buf[n++] = '%';
    buf[n++] = 't';
    char rev[10];
    u32 t = 0;
    u32 v = p.tmpCounter++;
    do
    {
        rev[t++] = static_cast<char>('0' + (v % 10u));
        v /= 10u;
    } while (v != 0);
    while (t != 0)
        buf[n++] = rev[--t];
    buf[n] = '\0';
    outLen = n;
    return buf;
}

AstNode* MkCallN(Parser& p, AstNode* callee, AstNode* const* args, u32 argc)
{
    AstNode* call = p.Node(Ast::Call);
    if (!call)
        return nullptr;
    call->a = callee;
    if (argc)
    {
        call->kids = p.arena.NewArray<AstNode*>(argc);
        if (!call->kids)
        {
            p.Fail("out of memory");
            return nullptr;
        }
        for (u32 i = 0; i < argc; ++i)
            call->kids[i] = args[i];
    }
    call->kidCount = argc;
    return call;
}

// `%name(arg)` -- call one of the hidden destructuring natives.
AstNode* MkHiddenCall1(Parser& p, const char* name, AstNode* arg)
{
    AstNode* args[1] = {arg};
    return MkCallN(p, MkIdent(p, name, static_cast<u32>(duetos::core::StrLen(name))), args, 1);
}

AstNode* MkTernary(Parser& p, AstNode* c, AstNode* a, AstNode* b)
{
    AstNode* n = p.Node(Ast::Ternary);
    if (n)
    {
        n->a = c;
        n->b = a;
        n->c = b;
    }
    return n;
}

// `v === undefined ? dflt : v` where v is an identifier (evaluated twice,
// which is side-effect free for an identifier).
AstNode* MkDefaulted(Parser& p, const char* name, u32 len, AstNode* dflt)
{
    AstNode* test = MkPair(p, Ast::Binary, Op::StrictEq, MkIdent(p, name, len), p.Node(Ast::UndefinedLit));
    return MkTernary(p, test, dflt, MkIdent(p, name, len));
}

AstNode* MkReturn(Parser& p, AstNode* e)
{
    AstNode* n = p.Node(Ast::Return);
    if (n)
        n->a = e;
    return n;
}

// A scope-less statement list (bindings land in the enclosing scope).
AstNode* MkSeqBlock(Parser& p, const NodeVec& v)
{
    if (v.n == 1)
        return v.data[0];
    AstNode* blk = MkBlock(p, v.data, v.n);
    if (blk)
        blk->boolVal = true;
    return blk;
}

// Lower a binding/assignment target against `value`, appending statements:
//   decl mode (assign == false): `<declKind> name = value` for each leaf
//   assign mode (assign == true): `leaf = value` (leaf may be a member ref)
// Temporaries are always `let` in the same statement list. A default is
// applied as `(%u = elem) === undefined ? dflt : %u`.
bool LowerBinding(Parser& p, AstNode* target, AstNode* value, bool assign, u8 declKind, NodeVec& out);

AstNode* LowerDefault(Parser& p, AstNode* elem, AstNode* dflt, NodeVec& out)
{
    if (!dflt)
        return elem;
    u32 ul = 0;
    const char* u = MkTmpName(p, ul);
    out.Push(p, MkDecl(p, 1, u, ul, elem));
    return MkDefaulted(p, u, ul, dflt);
}

bool LowerBinding(Parser& p, AstNode* target, AstNode* value, bool assign, u8 declKind, NodeVec& out)
{
    if (!p.ok || !target)
        return false;
    switch (target->kind)
    {
    case Ast::Ident:
        if (assign)
            return out.Push(p, MkAssignStmt(p, target->str, target->strLen, value));
        return out.Push(p, MkDecl(p, declKind, target->str, target->strLen, value));
    case Ast::Member:
    case Ast::Index:
        if (!assign)
        {
            p.Fail("invalid destructuring target");
            return false;
        }
        return out.Push(p, MkExprStmt(p, MkPair(p, Ast::Assign, Op::AssignPlain, target, value)));
    case Ast::ArrayPat:
    {
        u32 tl = 0;
        const char* t = MkTmpName(p, tl);
        // Without a rest element only kidCount values are taken (and the
        // iterator closed), so `let [a, b] = infiniteIterable` terminates.
        AstNode* src = nullptr;
        if (target->c)
            src = MkHiddenCall1(p, "%iterToArray", value);
        else
        {
            AstNode* lim[2] = {value, MkInt(p, static_cast<i64>(target->kidCount))};
            src = MkCallN(p, MkIdent(p, "%iterToArray", 12), lim, 2);
        }
        if (!out.Push(p, MkDecl(p, 1, t, tl, src)))
            return false;
        for (u32 i = 0; i < target->kidCount; ++i)
        {
            AstNode* el = target->kids[i];
            if (!el || el->kind == Ast::Hole)
                continue;
            AstNode* elem = MkPair(p, Ast::Index, Op::None, MkIdent(p, t, tl), MkInt(p, static_cast<i64>(i)));
            elem = LowerDefault(p, elem, target->defaults ? target->defaults[i] : nullptr, out);
            if (!LowerBinding(p, el, elem, assign, declKind, out))
                return false;
        }
        if (target->c)
        {
            AstNode* args[1] = {MkInt(p, static_cast<i64>(target->kidCount))};
            AstNode* rest = MkCallN(p, MkMember(p, MkIdent(p, t, tl), "slice", 5), args, 1);
            if (!LowerBinding(p, target->c, rest, assign, declKind, out))
                return false;
        }
        return p.ok;
    }
    case Ast::ObjectPat:
    {
        u32 tl = 0;
        const char* t = MkTmpName(p, tl);
        if (!out.Push(p, MkDecl(p, 1, t, tl, MkHiddenCall1(p, "%reqObj", value))))
            return false;
        NodeVec restKeys;
        for (u32 i = 0; i < target->kidCount; ++i)
        {
            AstNode* keyNode = nullptr;
            if (target->keyExprs && target->keyExprs[i])
            {
                u32 kl = 0;
                const char* k = MkTmpName(p, kl);
                out.Push(p, MkDecl(p, 1, k, kl, MkHiddenCall1(p, "%toKey", target->keyExprs[i])));
                keyNode = MkIdent(p, k, kl);
                restKeys.Push(p, MkIdent(p, k, kl));
            }
            else
            {
                keyNode = MkStr(p, target->keys[i], target->keyLens[i]);
                restKeys.Push(p, MkStr(p, target->keys[i], target->keyLens[i]));
            }
            AstNode* elem = MkPair(p, Ast::Index, Op::None, MkIdent(p, t, tl), keyNode);
            elem = LowerDefault(p, elem, target->defaults ? target->defaults[i] : nullptr, out);
            if (!LowerBinding(p, target->kids[i], elem, assign, declKind, out))
                return false;
        }
        if (target->c)
        {
            AstNode* keyArr = p.Node(Ast::ArrayLit);
            if (!keyArr)
                return false;
            keyArr->kids = restKeys.Finish(p);
            keyArr->kidCount = restKeys.n;
            AstNode* args[2] = {MkIdent(p, t, tl), keyArr};
            AstNode* rest = MkCallN(p, MkIdent(p, "%objRest", 8), args, 2);
            if (!LowerBinding(p, target->c, rest, assign, declKind, out))
                return false;
        }
        return p.ok;
    }
    default:
        p.Fail("invalid destructuring target");
        return false;
    }
}

// Expression-position destructuring assignment `pattern = rhs`, lowered
// to `((%v) => { <assignments>; return %v; })(rhs)`.
AstNode* LowerAssignPatternExpr(Parser& p, AstNode* pattern, AstNode* rhs)
{
    u32 vl = 0;
    const char* v = MkTmpName(p, vl);
    NodeVec stmts;
    if (!LowerBinding(p, pattern, MkIdent(p, v, vl), true, 1, stmts))
        return nullptr;
    stmts.Push(p, MkReturn(p, MkIdent(p, v, vl)));
    AstNode* arrow = p.Node(Ast::Arrow);
    if (!arrow)
        return nullptr;
    arrow->kids = p.arena.NewArray<AstNode*>(1);
    if (!arrow->kids)
    {
        p.Fail("out of memory");
        return nullptr;
    }
    arrow->kids[0] = MkIdent(p, v, vl);
    arrow->kidCount = 1;
    arrow->a = MkBlock(p, stmts.data, stmts.n);
    AstNode* args[1] = {rhs};
    return MkCallN(p, arrow, args, 1);
}

// Binary binding powers (higher = tighter). 0 == not a binary op here.
struct BinInfo
{
    Op op;
    int bp;
};

constexpr int kPowBp = 12; // `**`, the only right-associative one

BinInfo BinOpOf(Tok k)
{
    switch (k)
    {
    case Tok::Nullish:
        return {Op::Nullish, 1};
    case Tok::OrOr:
        return {Op::Or, 2};
    case Tok::AndAnd:
        return {Op::And, 3};
    case Tok::Pipe:
        return {Op::BitOr, 4};
    case Tok::Caret:
        return {Op::BitXor, 5};
    case Tok::Amp:
        return {Op::BitAnd, 6};
    case Tok::EqEq:
        return {Op::EqEq, 7};
    case Tok::NotEq:
        return {Op::NotEq, 7};
    case Tok::EqEqEq:
        return {Op::StrictEq, 7};
    case Tok::NotEqEq:
        return {Op::StrictNotEq, 7};
    case Tok::Lt:
        return {Op::Lt, 8};
    case Tok::Gt:
        return {Op::Gt, 8};
    case Tok::LtEq:
        return {Op::Le, 8};
    case Tok::GtEq:
        return {Op::Ge, 8};
    case Tok::KwIn:
        return {Op::In, 8};
    case Tok::KwInstanceof:
        return {Op::Instanceof, 8};
    case Tok::Shl:
        return {Op::Shl, 9};
    case Tok::Shr:
        return {Op::Shr, 9};
    case Tok::UShr:
        return {Op::UShr, 9};
    case Tok::Plus:
        return {Op::Add, 10};
    case Tok::Minus:
        return {Op::Sub, 10};
    case Tok::Star:
        return {Op::Mul, 11};
    case Tok::Slash:
        return {Op::Div, 11};
    case Tok::Percent:
        return {Op::Mod, 11};
    case Tok::StarStar:
        return {Op::Pow, kPowBp};
    default:
        return {Op::None, 0};
    }
}

// Collect a comma-separated list terminated by `close`. `...expr` becomes
// an Ast::Spread element; with `allowHoles` (array literals) an elided
// element becomes Ast::Hole. A trailing comma is accepted.
AstNode** ParseExprList(Parser& p, Tok close, u32& outCount, bool allowHoles = false)
{
    NoInScope noIn(p, false);
    NodeVec items;
    outCount = 0;
    while (p.ok && !p.Is(close) && !p.AtEnd())
    {
        if (allowHoles && p.Is(Tok::Comma))
        {
            p.Adv();
            items.Push(p, p.Node(Ast::Hole));
            continue;
        }
        AstNode* e = nullptr;
        if (p.Is(Tok::Ellipsis))
        {
            p.Adv();
            e = p.Node(Ast::Spread);
            if (e)
                e->a = ParseAssign(p);
        }
        else
        {
            e = ParseAssign(p);
        }
        if (!p.ok)
            return nullptr;
        items.Push(p, e);
        if (!p.Accept(Tok::Comma))
            break;
    }
    if (!p.ok)
        return nullptr;
    outCount = items.n;
    return items.Finish(p);
}

// ---------------------------------------------------------------------------
// Binding patterns (declarations, parameters, catch, for-in/of heads).
// ---------------------------------------------------------------------------

AstNode* ParseBindingTarget(Parser& p);

// Shared tail for pattern nodes: copy the element / default vectors in.
bool FinishPattern(Parser& p, AstNode* pat, const NodeVec& elems, const NodeVec& defs)
{
    pat->kidCount = elems.n;
    pat->kids = elems.Finish(p);
    pat->defaults = defs.Finish(p);
    return p.ok;
}

AstNode* ParseArrayPattern(Parser& p)
{
    AstNode* pat = p.Node(Ast::ArrayPat);
    if (!pat)
        return nullptr;
    p.Adv(); // [
    NodeVec elems;
    NodeVec defs;
    while (p.ok && !p.Is(Tok::RBracket) && !p.AtEnd())
    {
        if (p.Is(Tok::Comma))
        {
            p.Adv();
            elems.Push(p, p.Node(Ast::Hole));
            defs.Push(p, nullptr);
            continue;
        }
        if (p.Accept(Tok::Ellipsis))
        {
            pat->c = ParseBindingTarget(p);
            if (!p.Is(Tok::RBracket))
                p.Fail("rest element must be last in an array pattern");
            break;
        }
        AstNode* t = ParseBindingTarget(p);
        AstNode* d = nullptr;
        if (p.ok && p.Accept(Tok::Assign))
            d = ParseAssign(p);
        elems.Push(p, t);
        defs.Push(p, d);
        if (!p.Accept(Tok::Comma))
            break;
    }
    if (!p.Expect(Tok::RBracket, "expected ']' to close array pattern"))
        return nullptr;
    return FinishPattern(p, pat, elems, defs) ? pat : nullptr;
}

AstNode* ParseObjectPattern(Parser& p)
{
    AstNode* pat = p.Node(Ast::ObjectPat);
    if (!pat)
        return nullptr;
    p.Adv(); // {
    NodeVec elems;
    NodeVec defs;
    NodeVec keyExprs;
    ArenaVec<const char*, 16> keys;
    ArenaVec<u32, 16> keyLens;
    bool computed = false;
    while (p.ok && !p.Is(Tok::RBrace) && !p.AtEnd())
    {
        if (p.Accept(Tok::Ellipsis))
        {
            if (!p.Is(Tok::Ident))
            {
                p.Fail("object rest element must be an identifier");
                return nullptr;
            }
            pat->c = MkIdent(p, p.Cur().start, p.Cur().len);
            p.Adv();
            if (!p.Is(Tok::RBrace))
                p.Fail("rest element must be last in an object pattern");
            break;
        }
        const char* key = nullptr;
        u32 keyLen = 0;
        AstNode* keyExpr = nullptr;
        bool shorthandOk = false;
        if (p.Is(Tok::LBracket))
        {
            p.Adv();
            keyExpr = ParseAssign(p);
            p.Expect(Tok::RBracket, "expected ']' after computed key");
            computed = true;
        }
        else if (p.Is(Tok::String))
        {
            key = p.Cur().strData;
            keyLen = p.Cur().strLen;
            p.Adv();
        }
        else if (IsIdentName(p.Kind()) || p.Is(Tok::Number))
        {
            shorthandOk = p.Is(Tok::Ident);
            key = p.Cur().start;
            keyLen = p.Cur().len;
            p.Adv();
        }
        else
        {
            p.Fail("expected property name in object pattern");
            return nullptr;
        }
        AstNode* target = nullptr;
        if (p.Accept(Tok::Colon))
            target = ParseBindingTarget(p);
        else if (shorthandOk)
            target = MkIdent(p, key, keyLen);
        else
        {
            p.Fail("expected ':' in object pattern");
            return nullptr;
        }
        AstNode* d = nullptr;
        if (p.ok && p.Accept(Tok::Assign))
            d = ParseAssign(p);
        elems.Push(p, target);
        defs.Push(p, d);
        keyExprs.Push(p, keyExpr);
        keys.Push(p, key);
        keyLens.Push(p, keyLen);
        if (!p.Accept(Tok::Comma))
            break;
    }
    if (!p.Expect(Tok::RBrace, "expected '}' to close object pattern"))
        return nullptr;
    pat->keys = keys.Finish(p);
    pat->keyLens = keyLens.Finish(p);
    if (computed)
        pat->keyExprs = keyExprs.Finish(p);
    return FinishPattern(p, pat, elems, defs) ? pat : nullptr;
}

// `undefined` is an ordinary name to ECMA-262: `function (window, undefined)`.
// GAP: reading it always gives the value undefined, whatever was bound.
bool IsBindingName(Tok k)
{
    return k == Tok::Ident || k == Tok::KwUndefined;
}

AstNode* ParseBindingTarget(Parser& p)
{
    ParseRecurseGuard recurseGuard(p);
    if (ParseStackExhausted(p))
        return nullptr;
    if (p.Is(Tok::LBracket))
        return ParseArrayPattern(p);
    if (p.Is(Tok::LBrace))
        return ParseObjectPattern(p);
    if (IsBindingName(p.Kind()))
    {
        AstNode* id = MkIdent(p, p.Cur().start, p.Cur().len);
        p.Adv();
        return id;
    }
    p.Fail("expected binding identifier or pattern");
    return nullptr;
}

// Convert an already-parsed array/object literal on the left of `=` (or a
// for-in/of head) into an assignment pattern.
AstNode* ToAssignPattern(Parser& p, AstNode* e)
{
    if (!e || !p.ok)
        return nullptr;
    if (e->kind == Ast::Ident || e->kind == Ast::Member || e->kind == Ast::Index)
        return e;
    if (e->kind == Ast::ArrayLit)
    {
        AstNode* pat = p.Node(Ast::ArrayPat);
        if (!pat)
            return nullptr;
        NodeVec elems;
        NodeVec defs;
        for (u32 i = 0; i < e->kidCount; ++i)
        {
            AstNode* k = e->kids[i];
            if (k && k->kind == Ast::Spread)
            {
                if (i + 1 != e->kidCount)
                {
                    p.Fail("rest element must be last in an array pattern");
                    return nullptr;
                }
                pat->c = ToAssignPattern(p, k->a);
                break;
            }
            if (k && k->kind == Ast::Hole)
            {
                elems.Push(p, k);
                defs.Push(p, nullptr);
                continue;
            }
            if (k && k->kind == Ast::Assign && k->op == Op::AssignPlain)
            {
                elems.Push(p, ToAssignPattern(p, k->a));
                defs.Push(p, k->b);
                continue;
            }
            elems.Push(p, ToAssignPattern(p, k));
            defs.Push(p, nullptr);
        }
        return FinishPattern(p, pat, elems, defs) ? pat : nullptr;
    }
    if (e->kind == Ast::ObjectLit)
    {
        AstNode* pat = p.Node(Ast::ObjectPat);
        if (!pat)
            return nullptr;
        NodeVec elems;
        NodeVec defs;
        NodeVec keyExprs;
        ArenaVec<const char*, 16> keys;
        ArenaVec<u32, 16> keyLens;
        for (u32 i = 0; i < e->kidCount; ++i)
        {
            const u8 kind = e->entryKinds ? e->entryKinds[i] : kObjEntryValue;
            AstNode* v = e->kids[i];
            if (kind == kObjEntrySpread)
            {
                if (i + 1 != e->kidCount || !v || !v->a || v->a->kind != Ast::Ident)
                {
                    p.Fail("invalid object rest in assignment pattern");
                    return nullptr;
                }
                pat->c = v->a;
                break;
            }
            if (kind == kObjEntryGetter || kind == kObjEntrySetter || (v && v->kind == Ast::Function))
            {
                p.Fail("invalid destructuring target");
                return nullptr;
            }
            AstNode* d = nullptr;
            if (v && v->kind == Ast::Assign && v->op == Op::AssignPlain)
            {
                d = v->b;
                v = v->a;
            }
            elems.Push(p, ToAssignPattern(p, v));
            defs.Push(p, d);
            keyExprs.Push(p, e->keyExprs ? e->keyExprs[i] : nullptr);
            keys.Push(p, e->keys[i]);
            keyLens.Push(p, e->keyLens[i]);
        }
        pat->keys = keys.Finish(p);
        pat->keyLens = keyLens.Finish(p);
        if (e->keyExprs)
            pat->keyExprs = keyExprs.Finish(p);
        return FinishPattern(p, pat, elems, defs) ? pat : nullptr;
    }
    p.Fail("invalid destructuring target");
    return nullptr;
}

// Parse a parameter list (the cursor is just past '('; stops at ')').
// Simple identifiers become Ident params; a rest parameter becomes an
// Ast::Spread param; defaults and patterns are bound to hidden names and
// lowered into `prologue` (prepended to the body by ApplyPrologue).
// fn->numI receives the function's `length` (params before the first
// default / rest).
void ParseParams(Parser& p, AstNode* fn, NodeVec& prologue)
{
    NoInScope noIn(p, false);
    NodeVec params;
    i64 formalLen = 0;
    bool sawDefault = false;
    while (p.ok && !p.Is(Tok::RParen) && !p.AtEnd())
    {
        if (p.Accept(Tok::Ellipsis))
        {
            AstNode* target = ParseBindingTarget(p);
            if (!p.ok)
                return;
            AstNode* rest = p.Node(Ast::Spread);
            if (!rest)
                return;
            if (target->kind == Ast::Ident)
                rest->a = target;
            else
            {
                u32 hl = 0;
                const char* h = MkTmpName(p, hl);
                rest->a = MkIdent(p, h, hl);
                LowerBinding(p, target, MkIdent(p, h, hl), false, 1, prologue);
            }
            params.Push(p, rest);
            sawDefault = true;
            if (!p.Is(Tok::RParen))
                p.Fail("rest parameter must be last");
            break;
        }
        AstNode* target = ParseBindingTarget(p);
        AstNode* dflt = nullptr;
        if (p.ok && p.Accept(Tok::Assign))
            dflt = ParseAssign(p);
        if (!p.ok)
            return;
        if (dflt)
            sawDefault = true;
        if (!sawDefault)
            ++formalLen;
        if (target->kind == Ast::Ident)
        {
            params.Push(p, target);
            if (dflt)
                prologue.Push(
                    p, MkAssignStmt(p, target->str, target->strLen, MkDefaulted(p, target->str, target->strLen, dflt)));
        }
        else
        {
            u32 hl = 0;
            const char* h = MkTmpName(p, hl);
            params.Push(p, MkIdent(p, h, hl));
            AstNode* value = dflt ? MkDefaulted(p, h, hl, dflt) : MkIdent(p, h, hl);
            LowerBinding(p, target, value, false, 1, prologue);
        }
        if (!p.Accept(Tok::Comma))
            break;
    }
    fn->kidCount = params.n;
    fn->kids = params.Finish(p);
    fn->numI = formalLen;
}

// Prepend a parameter prologue to a function / arrow body.
void ApplyPrologue(Parser& p, AstNode* fn, const NodeVec& prologue)
{
    if (!p.ok || prologue.n == 0 || !fn->a)
        return;
    AstNode* body = fn->a;
    NodeVec all;
    for (u32 i = 0; i < prologue.n; ++i)
        all.Push(p, prologue.data[i]);
    if (body->kind == Ast::Block)
    {
        for (u32 i = 0; i < body->kidCount; ++i)
            all.Push(p, body->kids[i]);
    }
    else
    {
        all.Push(p, body); // arrow expression body (a Return node)
    }
    AstNode* blk = MkBlock(p, all.data, all.n);
    if (blk)
        fn->a = blk;
}

// `( params ) { body }` for function expressions / declarations / methods.
void ParseFunctionTail(Parser& p, AstNode* fn)
{
    if (!p.Expect(Tok::LParen, "expected '(' before parameters"))
        return;
    NodeVec prologue;
    LabelFrame labels(p);
    FnKindScope fnKind(p, fn->fnUses);
    const bool outerArguments = p.argumentsUsed; // an arrow shares its parent's, this does not
    p.argumentsUsed = false;
    ParseParams(p, fn, prologue);
    if (!p.ok)
        return;
    if (!p.Expect(Tok::RParen, "expected ')' after parameters"))
        return;
    {
        ContCtxScope fnCtx(p, kContNone);
        NoInScope noIn(p, false);
        fn->a = ParseBlock(p);
    }
    if (p.argumentsUsed)
        fn->fnUses |= kFnUsesArguments;
    p.argumentsUsed = outerArguments;
    ApplyPrologue(p, fn, prologue);
}

// True if the slice [s, s+n) equals the NUL-terminated literal `lit`.
bool SliceEq(const char* s, u32 n, const char* lit)
{
    if (!s)
        return false;
    const u32 ln = static_cast<u32>(duetos::core::StrLen(lit));
    if (n != ln)
        return false;
    for (u32 i = 0; i < n; ++i)
        if (s[i] != lit[i])
            return false;
    return true;
}

// True if the current token is the contextual word `w` (an identifier).
bool IsWord(const Token& t, const char* w)
{
    return t.kind == Tok::Ident && SliceEq(t.start, t.len, w);
}

// Can token `k` begin a property key (IdentifierName / string / number / [ )?
bool IsKeyStart(Tok k)
{
    return IsIdentName(k) || k == Tok::String || k == Tok::Number || k == Tok::LBracket;
}

// `async` and `*` before a method name, as kFnIs* bits. `async` alone can
// also be a key or a method name: it is a prefix only when a key follows.
u8 ParseMethodPrefix(Parser& p)
{
    u8 bits = 0;
    if (IsWord(p.Cur(), "async") && !p.Peek(1).newlineBefore &&
        (IsKeyStart(p.Peek(1).kind) || p.Peek(1).kind == Tok::Star))
    {
        bits |= kFnIsAsync;
        p.Adv();
    }
    if (p.Accept(Tok::Star))
        bits |= kFnIsGenerator;
    if (bits == (kFnIsAsync | kFnIsGenerator))
        p.Fail("async generators are not supported");
    return bits;
}

// Object literal: { key: value, [expr]: value, method(params) { ... },
// get k() {}, set k(v) {}, ...spread, shorthand, __proto__: v }
AstNode* ParseObjectLit(Parser& p)
{
    AstNode* obj = p.Node(Ast::ObjectLit);
    if (!obj)
        return nullptr;
    NoInScope noIn(p, false);
    p.Adv(); // {
    NodeVec vals;
    NodeVec keyExprs;
    ArenaVec<const char*, 16> keys;
    ArenaVec<u32, 16> keyLens;
    ArenaVec<u8, 16> kinds;
    bool hasComputed = false;
    bool hasKinds = false;
    while (p.ok && !p.Is(Tok::RBrace) && !p.AtEnd())
    {
        const char* key = nullptr;
        u32 keyLen = 0;
        AstNode* keyExpr = nullptr;
        AstNode* val = nullptr;
        u8 kind = kObjEntryValue;

        if (p.Accept(Tok::Ellipsis))
        {
            val = p.Node(Ast::Spread);
            if (val)
                val->a = ParseAssign(p);
            kind = kObjEntrySpread;
        }
        else
        {
            const u8 fnBits = ParseMethodPrefix(p);
            // `get` / `set` accessor prefix (only when a key follows).
            if (fnBits == 0 && (IsWord(p.Cur(), "get") || IsWord(p.Cur(), "set")) && IsKeyStart(p.Peek(1).kind))
            {
                kind = (p.Cur().start[0] == 'g') ? kObjEntryGetter : kObjEntrySetter;
                p.Adv();
            }
            bool isPlainIdentKey = false;
            if (p.Is(Tok::LBracket))
            {
                p.Adv(); // '['
                keyExpr = ParseAssign(p);
                if (!p.ok)
                    return nullptr;
                if (!p.Expect(Tok::RBracket, "expected ']' after computed property key"))
                    return nullptr;
                hasComputed = true;
            }
            else if (p.Is(Tok::String))
            {
                key = p.Cur().strData;
                keyLen = p.Cur().strLen;
                p.Adv();
            }
            else if (IsIdentName(p.Kind()) || p.Is(Tok::Number))
            {
                isPlainIdentKey = p.Is(Tok::Ident);
                key = p.Cur().start;
                keyLen = p.Cur().len;
                p.Adv();
            }
            else
            {
                p.Fail("expected object key");
                return nullptr;
            }

            if (p.Is(Tok::LParen))
            {
                // Method shorthand / accessor body.
                AstNode* fn = p.Node(Ast::Function);
                if (!fn)
                    return nullptr;
                fn->str = key;
                fn->strLen = keyLen;
                fn->declKind = 3; // method: not constructible
                fn->fnUses |= fnBits;
                ParseFunctionTail(p, fn);
                if (!p.ok)
                    return nullptr;
                val = fn;
            }
            else if (kind != kObjEntryValue || fnBits != 0)
            {
                p.Fail("expected '(' after accessor name");
                return nullptr;
            }
            else if (isPlainIdentKey && (p.Is(Tok::Comma) || p.Is(Tok::RBrace)))
            {
                // ES6 property shorthand: `{ x, y }` => `{ x: x, y: y }`.
                val = MkIdent(p, key, keyLen);
            }
            else if (isPlainIdentKey && p.Is(Tok::Assign))
            {
                // CoverInitializedName `{ a = 1 }`: valid only as a pattern.
                p.Adv();
                val = MkPair(p, Ast::Assign, Op::AssignPlain, MkIdent(p, key, keyLen), ParseAssign(p));
                obj->boolVal = true;
            }
            else
            {
                if (!p.Expect(Tok::Colon, "expected ':' in object literal"))
                    return nullptr;
                val = ParseAssign(p);
                if (!keyExpr && SliceEq(key, keyLen, "__proto__"))
                    kind = kObjEntryProto;
            }
        }
        if (!p.ok)
            return nullptr;
        if (kind != kObjEntryValue)
            hasKinds = true;
        vals.Push(p, val);
        keyExprs.Push(p, keyExpr);
        keys.Push(p, key);
        keyLens.Push(p, keyLen);
        kinds.Push(p, kind);
        if (!p.Accept(Tok::Comma))
            break;
    }
    if (!p.Expect(Tok::RBrace, "expected '}' to close object literal"))
        return nullptr;
    obj->kidCount = vals.n;
    obj->kids = vals.Finish(p);
    obj->keys = keys.Finish(p);
    obj->keyLens = keyLens.Finish(p);
    if (hasComputed)
        obj->keyExprs = keyExprs.Finish(p);
    if (hasKinds)
        obj->entryKinds = kinds.Finish(p);
    return p.ok ? obj : nullptr;
}

// Detect an arrow function: `( params ) =>` or `ident =>`.
// ES2023 §15.3 enforces `[no LineTerminator here]` before `=>`.
bool LooksLikeArrow(Parser& p)
{
    if (IsBindingName(p.Kind()) && p.Peek(1).kind == Tok::Arrow && !p.Peek(1).newlineBefore)
        return true;
    if (!p.Is(Tok::LParen))
        return false;
    // scan forward to the matching ')' then check for '=>'
    u32 depth = 0;
    for (u32 i = p.pos; i < p.n; ++i)
    {
        Tok k = p.t[i].kind;
        if (k == Tok::LParen)
            depth++;
        else if (k == Tok::RParen)
        {
            depth--;
            if (depth == 0)
            {
                const Token& next = p.t[i + 1 < p.n ? i + 1 : i];
                return next.kind == Tok::Arrow && !next.newlineBefore;
            }
        }
        else if (k == Tok::Eof)
            return false;
    }
    return false;
}

AstNode* ParseArrow(Parser& p, bool isAsync = false)
{
    AstNode* fn = p.Node(Ast::Arrow);
    if (!fn)
        return nullptr;
    if (isAsync)
        fn->fnUses |= kFnIsAsync;
    NodeVec prologue;
    LabelFrame labels(p);
    FnKindScope fnKind(p, fn->fnUses);
    if (IsBindingName(p.Kind()))
    {
        // single param without parens
        fn->kids = p.arena.NewArray<AstNode*>(1);
        if (!fn->kids)
        {
            p.Fail("out of memory");
            return nullptr;
        }
        fn->kids[0] = MkIdent(p, p.Cur().start, p.Cur().len);
        fn->kidCount = 1;
        fn->numI = 1;
        p.Adv();
    }
    else
    {
        p.Expect(Tok::LParen, "expected '('");
        ParseParams(p, fn, prologue);
        if (!p.ok)
            return nullptr;
        p.Expect(Tok::RParen, "expected ')'");
    }
    p.Expect(Tok::Arrow, "expected '=>'");
    if (!p.ok)
        return nullptr;
    if (p.Is(Tok::LBrace))
    {
        ContCtxScope fnCtx(p, kContNone);
        NoInScope noIn(p, false);
        fn->a = ParseBlock(p); // block body
    }
    else
    {
        // expression body: wrap in an implicit return for the interp.
        AstNode* ret = p.Node(Ast::Return);
        if (!ret)
            return nullptr;
        ret->a = ParseAssign(p);
        fn->a = ret;
    }
    ApplyPrologue(p, fn, prologue);
    return p.ok ? fn : nullptr;
}

AstNode* ParseFunctionExpr(Parser& p, bool isAsync = false)
{
    AstNode* fn = p.Node(Ast::Function);
    if (!fn)
        return nullptr;
    p.Adv(); // 'function'
    if (isAsync)
        fn->fnUses |= kFnIsAsync;
    if (p.Accept(Tok::Star))
    {
        if (isAsync)
        {
            p.Fail("async generators are not supported");
            return nullptr;
        }
        fn->fnUses |= kFnIsGenerator;
    }
    if (p.Is(Tok::Ident))
    {
        fn->str = p.Cur().start;
        fn->strLen = p.Cur().len;
        p.Adv();
        SelfName self{fn->str, fn->strLen, false, p.selfNames};
        p.selfNames = &self;
        ParseFunctionTail(p, fn);
        p.selfNames = self.outer;
        if (self.used)
            fn->fnUses |= kFnUsesSelfName;
        return p.ok ? fn : nullptr;
    }
    ParseFunctionTail(p, fn);
    return p.ok ? fn : nullptr;
}

// class [Name] [extends Expr] { members }
AstNode* ParsePostfix(Parser& p);
void ExpectSemi(Parser& p);

AstNode* ParseClass(Parser& p, bool isDecl)
{
    AstNode* cls = p.Node(Ast::Class);
    if (!cls)
        return nullptr;
    p.Adv(); // 'class'
    cls->boolVal = isDecl;
    if (p.Is(Tok::Ident))
    {
        cls->str = p.Cur().start;
        cls->strLen = p.Cur().len;
        p.Adv();
    }
    else if (isDecl)
    {
        p.Fail("class declaration requires a name");
        return nullptr;
    }
    if (p.Accept(Tok::KwExtends))
    {
        cls->a = ParsePostfix(p);
        if (!p.ok)
            return nullptr;
    }
    if (!p.Expect(Tok::LBrace, "expected '{' to open class body"))
        return nullptr;
    NodeVec members;
    AstNode* ctor = nullptr;
    while (p.ok && !p.Is(Tok::RBrace) && !p.AtEnd())
    {
        if (p.Accept(Tok::Semicolon))
            continue;
        AstNode* m = p.Node(Ast::ClassMember);
        if (!m)
            return nullptr;
        if (IsWord(p.Cur(), "static") && p.Peek(1).kind != Tok::LParen && p.Peek(1).kind != Tok::Assign &&
            p.Peek(1).kind != Tok::Semicolon && p.Peek(1).kind != Tok::RBrace)
        {
            if (p.Peek(1).kind == Tok::LBrace)
            {
                p.Fail("class static blocks are not supported");
                return nullptr;
            }
            m->boolVal = true;
            p.Adv();
        }
        const u8 fnBits = ParseMethodPrefix(p);
        if (fnBits == 0 && (IsWord(p.Cur(), "get") || IsWord(p.Cur(), "set")) && IsKeyStart(p.Peek(1).kind))
        {
            m->declKind = (p.Cur().start[0] == 'g') ? 1 : 2;
            p.Adv();
        }
        if (p.Is(Tok::LBracket))
        {
            p.Adv();
            NoInScope noIn(p, false);
            m->a = ParseAssign(p);
            p.Expect(Tok::RBracket, "expected ']' after computed member name");
        }
        else if (p.Is(Tok::String))
        {
            m->str = p.Cur().strData;
            m->strLen = p.Cur().strLen;
            p.Adv();
        }
        else if (IsIdentName(p.Kind()) || p.Is(Tok::Number))
        {
            m->str = p.Cur().start;
            m->strLen = p.Cur().len;
            p.Adv();
        }
        else
        {
            p.Fail("expected class member name");
            return nullptr;
        }
        if (!p.ok)
            return nullptr;
        if (p.Is(Tok::LParen))
        {
            AstNode* fn = p.Node(Ast::Function);
            if (!fn)
                return nullptr;
            fn->str = m->str;
            fn->strLen = m->strLen;
            fn->declKind = 3;
            fn->fnUses |= fnBits;
            ParseFunctionTail(p, fn);
            if (!p.ok)
                return nullptr;
            if (!m->boolVal && m->declKind == 0 && !m->a && SliceEq(m->str, m->strLen, "constructor"))
            {
                if (fnBits != 0)
                {
                    p.Fail("a class constructor cannot be async or a generator");
                    return nullptr;
                }
                if (ctor)
                {
                    p.Fail("a class may only have one constructor");
                    return nullptr;
                }
                fn->declKind = 0;
                fn->str = cls->str;
                fn->strLen = cls->strLen;
                ctor = fn;
                continue;
            }
            m->b = fn;
        }
        else
        {
            if (m->declKind != 0 || fnBits != 0)
            {
                p.Fail("expected '(' after accessor name");
                return nullptr;
            }
            m->declKind = 3; // field
            if (p.Accept(Tok::Assign))
            {
                NoInScope noIn(p, false);
                LabelFrame labels(p);
                FnKindScope fnKind(p, 0); // runs in the constructor, not in the function around the class
                m->b = ParseAssign(p);
            }
            ExpectSemi(p);
        }
        if (!p.ok)
            return nullptr;
        members.Push(p, m);
    }
    if (!p.Expect(Tok::RBrace, "expected '}' to close class body"))
        return nullptr;
    if (!ctor)
    {
        // Synthesized default constructor. Derived:
        //   constructor(...%args) { super(...%args); }
        ctor = p.Node(Ast::Function);
        if (!ctor)
            return nullptr;
        ctor->str = cls->str;
        ctor->strLen = cls->strLen;
        AstNode* body = p.Node(Ast::Block);
        if (!body)
            return nullptr;
        if (cls->a)
        {
            static const char kArgs[] = "%args";
            AstNode* rest = p.Node(Ast::Spread);
            AstNode* spread = p.Node(Ast::Spread);
            AstNode* sc = p.Node(Ast::SuperCall);
            if (!rest || !spread || !sc)
                return nullptr;
            rest->a = MkIdent(p, kArgs, 5);
            spread->a = MkIdent(p, kArgs, 5);
            ctor->kids = p.arena.NewArray<AstNode*>(1);
            sc->kids = p.arena.NewArray<AstNode*>(1);
            body->kids = p.arena.NewArray<AstNode*>(1);
            if (!ctor->kids || !sc->kids || !body->kids)
            {
                p.Fail("out of memory");
                return nullptr;
            }
            ctor->kids[0] = rest;
            ctor->kidCount = 1;
            sc->kids[0] = spread;
            sc->kidCount = 1;
            body->kids[0] = MkExprStmt(p, sc);
            body->kidCount = 1;
        }
        ctor->a = body;
    }
    cls->b = ctor;
    cls->kidCount = members.n;
    cls->kids = members.Finish(p);
    return p.ok ? cls : nullptr;
}

// Template literal: a TemplateStr head, then zero or more
// (TemplateExprStart expr TemplateExprEnd TemplateStr) groups. Folds
// into an Ast::Template node: keys[] = cooked chunks (kidCount+1 of
// them), kids[] = interpolated expressions.
AstNode* ParseTemplate(Parser& p)
{
    AstNode* tpl = p.Node(Ast::Template);
    if (!tpl)
        return nullptr;

    const char* chunks[65];
    u32 chunkLens[65];
    AstNode* exprs[64];
    u32 chunkCount = 0;
    u32 exprCount = 0;

    // head chunk
    chunks[chunkCount] = p.Cur().strData;
    chunkLens[chunkCount] = p.Cur().strLen;
    chunkCount++;
    p.Adv();

    while (p.Is(Tok::TemplateExprStart))
    {
        if (exprCount >= 64)
        {
            p.Fail("too many template interpolations");
            return nullptr;
        }
        p.Adv(); // ${
        exprs[exprCount] = ParseExpr(p);
        if (!p.ok)
            return nullptr;
        exprCount++;
        if (!p.Expect(Tok::TemplateExprEnd, "expected '}' to close template interpolation"))
            return nullptr;
        if (!p.Is(Tok::TemplateStr))
        {
            p.Fail("expected template chunk after interpolation");
            return nullptr;
        }
        chunks[chunkCount] = p.Cur().strData;
        chunkLens[chunkCount] = p.Cur().strLen;
        chunkCount++;
        p.Adv();
    }

    if (exprCount)
    {
        tpl->kids = p.arena.NewArray<AstNode*>(exprCount);
        if (!tpl->kids)
        {
            p.Fail("out of memory");
            return nullptr;
        }
        for (u32 i = 0; i < exprCount; ++i)
            tpl->kids[i] = exprs[i];
    }
    tpl->kidCount = exprCount;

    tpl->keys = p.arena.NewArray<const char*>(chunkCount);
    tpl->keyLens = p.arena.NewArray<u32>(chunkCount);
    if (!tpl->keys || !tpl->keyLens)
    {
        p.Fail("out of memory");
        return nullptr;
    }
    for (u32 i = 0; i < chunkCount; ++i)
    {
        tpl->keys[i] = chunks[i];
        tpl->keyLens[i] = chunkLens[i];
    }
    return tpl;
}

// tag`a${x}b` => Call(tag, [TemplateObj, x]). The TemplateObj carries the
// cooked chunks (keys[]) and raw chunks (kids[] StringLit, CRLF / CR
// normalized to LF as ES2023 §13.2.8.6 TRV requires).
AstNode* ParseTaggedTemplate(Parser& p, AstNode* tag)
{
    AstNode* tobj = p.Node(Ast::TemplateObj);
    AstNode* call = p.Node(Ast::Call);
    if (!tobj || !call)
        return nullptr;
    ArenaVec<const char*, 8> cooked;
    ArenaVec<u32, 8> cookedLens;
    NodeVec raws;
    NodeVec args;
    args.Push(p, tobj);
    auto takeChunk = [&]()
    {
        const Token& tk = p.Cur();
        cooked.Push(p, tk.strData);
        cookedLens.Push(p, tk.strLen);
        // Normalize raw line terminators.
        char* rbuf = static_cast<char*>(p.arena.Alloc(static_cast<u64>(tk.len) + 1u, 1));
        if (!rbuf)
        {
            p.Fail("out of memory");
            return;
        }
        u32 rn = 0;
        for (u32 i = 0; i < tk.len; ++i)
        {
            if (tk.start[i] == '\r')
            {
                rbuf[rn++] = '\n';
                if (i + 1 < tk.len && tk.start[i + 1] == '\n')
                    ++i;
            }
            else
                rbuf[rn++] = tk.start[i];
        }
        rbuf[rn] = '\0';
        raws.Push(p, MkStr(p, rbuf, rn));
        p.Adv();
    };
    takeChunk();
    while (p.ok && p.Is(Tok::TemplateExprStart))
    {
        p.Adv();
        args.Push(p, ParseExpr(p));
        if (!p.ok || !p.Expect(Tok::TemplateExprEnd, "expected '}' to close template interpolation"))
            return nullptr;
        if (!p.Is(Tok::TemplateStr))
        {
            p.Fail("expected template chunk after interpolation");
            return nullptr;
        }
        takeChunk();
    }
    if (!p.ok)
        return nullptr;
    tobj->keys = cooked.Finish(p);
    tobj->keyLens = cookedLens.Finish(p);
    tobj->kidCount = raws.n;
    tobj->kids = raws.Finish(p);
    call->a = tag;
    call->kidCount = args.n;
    call->kids = args.Finish(p);
    return p.ok ? call : nullptr;
}

AstNode* ParsePrimary(Parser& p)
{
    // SEC-007: bound expression-paren recursion against real native stack use.
    ParseRecurseGuard recurseGuard(p);
    if (ParseStackExhausted(p))
        return nullptr;

    if (LooksLikeArrow(p))
        return ParseArrow(p);
    if (IsWord(p.Cur(), "async") && !p.Peek(1).newlineBefore)
    {
        if (p.Peek(1).kind == Tok::KwFunction)
        {
            p.Adv();
            return ParseFunctionExpr(p, true);
        }
        // `async x => ...` / `async (a, b) => ...`; `async(a, b)` is a call.
        ++p.pos;
        if (LooksLikeArrow(p))
            return ParseArrow(p, true);
        --p.pos;
    }

    const Token& tk = p.Cur();
    switch (tk.kind)
    {
    case Tok::Number:
    {
        AstNode* n = p.Node(Ast::NumberLit);
        if (!n)
            return nullptr;
        if (tk.numIsInt)
        {
            n->numIsInt = true;
            n->numI = tk.numI;
        }
        else
        {
            JsValue v;
            if (!ParseNumberText(tk.start, tk.len, v))
            {
                p.Fail("invalid numeric literal");
                return nullptr;
            }
            n->numIsInt = v.as.num.isInt;
            n->numI = v.as.num.ival;
            n->numF = v.as.num.fval;
        }
        p.Adv();
        return n;
    }
    case Tok::String:
    {
        AstNode* n = p.Node(Ast::StringLit);
        if (!n)
            return nullptr;
        n->str = tk.strData;
        n->strLen = tk.strLen;
        p.Adv();
        return n;
    }
    case Tok::Regex:
    {
        AstNode* n = p.Node(Ast::RegexLit);
        if (!n)
            return nullptr;
        n->str = tk.strData;
        n->strLen = tk.strLen;
        n->reFlags = RegexFlags(tk);
        n->reFlagsLen = RegexFlagsLen(tk);
        p.Adv();
        return n;
    }
    case Tok::KwTrue:
    case Tok::KwFalse:
    {
        AstNode* n = p.Node(Ast::BoolLit);
        if (!n)
            return nullptr;
        n->boolVal = (tk.kind == Tok::KwTrue);
        p.Adv();
        return n;
    }
    case Tok::KwNull:
    {
        AstNode* n = p.Node(Ast::NullLit);
        p.Adv();
        return n;
    }
    case Tok::KwUndefined:
    {
        AstNode* n = p.Node(Ast::UndefinedLit);
        p.Adv();
        return n;
    }
    case Tok::Ident:
    {
        AstNode* n = p.Node(Ast::Ident);
        if (!n)
            return nullptr;
        n->str = tk.start;
        n->strLen = tk.len;
        p.Adv();
        return n;
    }
    case Tok::TemplateStr:
        return ParseTemplate(p);
    case Tok::KwFunction:
        return ParseFunctionExpr(p);
    case Tok::LParen:
    {
        NoInScope noIn(p, false);
        p.Adv();
        AstNode* e = ParseExpr(p);
        p.Expect(Tok::RParen, "expected ')'");
        p.parenExpr = e;
        return e;
    }
    case Tok::LBracket:
    {
        AstNode* arr = p.Node(Ast::ArrayLit);
        if (!arr)
            return nullptr;
        p.Adv();
        arr->kids = ParseExprList(p, Tok::RBracket, arr->kidCount, true);
        p.Expect(Tok::RBracket, "expected ']'");
        return arr;
    }
    case Tok::LBrace:
        return ParseObjectLit(p);
    case Tok::KwClass:
        return ParseClass(p, false);
    default:
        p.Fail("unexpected token in expression");
        return nullptr;
    }
}

// ++ / -- may only target an assignable reference (identifier, member,
// or index) — the same set DoAssign() can write back to.
static bool IsUpdateTarget(const AstNode* n)
{
    return n && (n->kind == Ast::Ident || n->kind == Ast::Member || n->kind == Ast::Index);
}

// Parse a `new Callee(args)` or `new Callee` expression cleanly so trailing
// member/call chains (e.g. `new Array(3).length`, `new Date(0).getFullYear()`)
// attach to the constructed instance instead of the constructor.
AstNode* ParseNewExpr(Parser& p)
{
    ParseRecurseGuard recurseGuard(p);
    if (ParseStackExhausted(p))
        return nullptr;
    p.Adv(); // 'new'
    AstNode* callee = p.Is(Tok::KwNew) ? ParseNewExpr(p) : ParsePrimary(p);
    if (!p.ok)
        return nullptr;
    while (p.ok && (p.Is(Tok::Dot) || p.Is(Tok::LBracket)))
    {
        if (p.Is(Tok::Dot))
        {
            p.Adv();
            if (!IsIdentName(p.Kind()))
            {
                p.Fail("expected property name after '.'");
                return nullptr;
            }
            AstNode* m = p.Node(Ast::Member);
            if (!m)
                return nullptr;
            m->a = callee;
            m->str = p.Cur().start;
            m->strLen = p.Cur().len;
            p.Adv();
            callee = m;
        }
        else
        {
            p.Adv();
            AstNode* idx = p.Node(Ast::Index);
            if (!idx)
                return nullptr;
            idx->a = callee;
            idx->b = ParseExpr(p);
            p.Expect(Tok::RBracket, "expected ']'");
            callee = idx;
        }
    }
    if (p.Is(Tok::QuestionDot))
        p.Fail("an optional chain cannot be constructed with 'new'");
    if (!p.ok)
        return nullptr;
    AstNode* call = p.Node(Ast::Call);
    if (!call)
        return nullptr;
    call->a = callee;
    call->boolVal = true;
    if (p.Is(Tok::LParen))
    {
        p.Adv();
        call->kids = ParseExprList(p, Tok::RParen, call->kidCount);
        p.Expect(Tok::RParen, "expected ')'");
    }
    return call;
}

// `super(args)`, `super.name`, `super[expr]`. Super property refs read
// through the hidden %sp binding (the home object's [[Prototype]]); the
// node's boolVal marks them so a call keeps the current `this`.
AstNode* ParseSuper(Parser& p)
{
    p.Adv(); // 'super'
    if (p.Is(Tok::LParen))
    {
        AstNode* sc = p.Node(Ast::SuperCall);
        if (!sc)
            return nullptr;
        p.Adv();
        sc->kids = ParseExprList(p, Tok::RParen, sc->kidCount);
        p.Expect(Tok::RParen, "expected ')'");
        return sc;
    }
    AstNode* home = MkIdent(p, "%sp", 3);
    if (p.Accept(Tok::Dot))
    {
        if (!IsIdentName(p.Kind()))
        {
            p.Fail("expected property name after 'super.'");
            return nullptr;
        }
        AstNode* m = MkMember(p, home, p.Cur().start, p.Cur().len);
        if (m)
            m->boolVal = true;
        p.Adv();
        return m;
    }
    if (p.Accept(Tok::LBracket))
    {
        AstNode* idx = MkPair(p, Ast::Index, Op::None, home, ParseExpr(p));
        if (idx)
            idx->boolVal = true;
        p.Expect(Tok::RBracket, "expected ']'");
        return idx;
    }
    p.Fail("'super' keyword unexpected here");
    return nullptr;
}

// Member access, indexing, and calls (left-associative postfix).
AstNode* ParsePostfix(Parser& p)
{
    AstNode* e = p.Is(Tok::KwNew) ? ParseNewExpr(p) : (p.Is(Tok::KwSuper) ? ParseSuper(p) : ParsePrimary(p));
    if (!p.ok)
        return nullptr;
    bool inChain = false; // a `?.` was seen: the rest of the links belong to its chain
    for (;;)
    {
        if (p.Is(Tok::TemplateStr))
        {
            if (inChain)
            {
                p.Fail("a template cannot follow an optional chain");
                return nullptr;
            }
            e = ParseTaggedTemplate(p, e);
            if (!p.ok)
                return nullptr;
            continue;
        }
        const bool optional = p.Accept(Tok::QuestionDot);
        inChain = inChain || optional;
        if (p.Is(Tok::LBracket))
        {
            p.Adv();
            AstNode* idx = p.Node(Ast::Index);
            if (!idx)
                return nullptr;
            idx->a = e;
            idx->b = ParseExpr(p);
            p.Expect(Tok::RBracket, "expected ']'");
            e = idx;
        }
        else if (p.Is(Tok::LParen))
        {
            p.Adv();
            AstNode* call = p.Node(Ast::Call);
            if (!call)
                return nullptr;
            call->a = e;
            call->kids = ParseExprList(p, Tok::RParen, call->kidCount);
            p.Expect(Tok::RParen, "expected ')'");
            e = call;
        }
        else if (optional || p.Accept(Tok::Dot))
        {
            if (!IsIdentName(p.Kind()))
            {
                p.Fail("expected property name after '.'");
                return nullptr;
            }
            AstNode* m = p.Node(Ast::Member);
            if (!m)
                return nullptr;
            m->a = e;
            m->str = p.Cur().start;
            m->strLen = p.Cur().len;
            p.Adv();
            e = m;
        }
        else
        {
            break;
        }
        if (!p.ok)
            return nullptr;
        if (optional)
            e->op = Op::Optional;
    }
    if (inChain)
    {
        // Not an assignment or `++` target: a chain may have no reference at all.
        // GAP: `(a?.b)()` calls with `this` undefined instead of `a` -- keep the
        // parentheses in the tree when a page needs it.
        AstNode* chain = p.Node(Ast::OptChain);
        if (!chain)
            return nullptr;
        chain->a = e;
        e = chain;
    }
    // Postfix increment/decrement: x++ / x-- — yields the OLD value.
    // ES2023 §13.4 [no LineTerminator here] ++ / --: if a line terminator
    // preceded `++` or `--`, do not consume it as a postfix operator; let
    // ASI terminate the statement so `a\n++b` parses as `a; ++b;`.
    if (!p.Cur().newlineBefore && (p.Is(Tok::PlusPlus) || p.Is(Tok::MinusMinus)) && IsUpdateTarget(e))
    {
        const bool inc = p.Is(Tok::PlusPlus);
        AstNode* n = p.Node(Ast::Update);
        if (!n)
            return nullptr;
        n->a = e;
        n->op = inc ? Op::Add : Op::Sub;
        n->boolVal = false; // postfix
        p.Adv();
        e = n;
    }
    return e;
}

AstNode* ParseUnary(Parser& p)
{
    if (p.inAsync && IsWord(p.Cur(), "await"))
    {
        ParseRecurseGuard recurseGuard(p);
        if (ParseStackExhausted(p))
            return nullptr;
        AstNode* n = p.Node(Ast::Await);
        if (!n)
            return nullptr;
        p.Adv();
        n->a = ParseUnary(p);
        return p.ok ? n : nullptr;
    }
    // Prefix increment/decrement: ++x / --x — yields the NEW value.
    if (p.Is(Tok::PlusPlus) || p.Is(Tok::MinusMinus))
    {
        ParseRecurseGuard recurseGuard(p);
        if (ParseStackExhausted(p))
            return nullptr;
        const bool inc = p.Is(Tok::PlusPlus);
        AstNode* n = p.Node(Ast::Update);
        if (!n)
            return nullptr;
        p.Adv();
        n->a = ParseUnary(p);
        if (!p.ok)
            return nullptr;
        if (!IsUpdateTarget(n->a))
        {
            p.Fail("invalid left-hand side in prefix operation");
            return nullptr;
        }
        n->op = inc ? Op::Add : Op::Sub;
        n->boolVal = true; // prefix
        return n;
    }

    Op op = Op::None;
    switch (p.Kind())
    {
    case Tok::Plus:
        op = Op::Pos;
        break;
    case Tok::Minus:
        op = Op::Neg;
        break;
    case Tok::Not:
        op = Op::NotOp;
        break;
    case Tok::Tilde:
        op = Op::BitNot;
        break;
    case Tok::KwTypeof:
        op = Op::Typeof;
        break;
    case Tok::KwVoid:
        op = Op::Void;
        break;
    case Tok::KwDelete:
    {
        ParseRecurseGuard recurseGuard(p);
        if (ParseStackExhausted(p))
            return nullptr;
        AstNode* n = p.Node(Ast::Delete);
        if (!n)
            return nullptr;
        p.Adv();
        n->a = ParseUnary(p);
        if (!p.ok)
            return nullptr;
        if (n->a->kind == Ast::OptChain && !n->a->boolVal)
        {
            // Delete the chain's last link, inside the chain: `delete a?.b` is
            // true without touching anything when `a` is null.
            AstNode* chain = n->a;
            n->a = chain->a;
            chain->a = n;
            chain->boolVal = true;
            return chain;
        }
        return n;
    }
    default:
        break;
    }
    if (op != Op::None)
    {
        ParseRecurseGuard recurseGuard(p);
        if (ParseStackExhausted(p))
            return nullptr;
        AstNode* n = p.Node(Ast::Unary);
        if (!n)
            return nullptr;
        n->op = op;
        p.Adv();
        n->a = ParseUnary(p);
        return n;
    }
    return ParsePostfix(p);
}

// True for an `&&` / `||` expression that was not closed by parentheses.
static bool IsBareAndOr(const Parser& p, const AstNode* n)
{
    return n->kind == Ast::Logical && n->op != Op::Nullish && n != p.parenExpr;
}

AstNode* ParseBinary(Parser& p, int minBp)
{
    AstNode* lhs = ParseUnary(p);
    if (!p.ok)
        return nullptr;
    for (;;)
    {
        BinInfo bi = BinOpOf(p.Kind());
        if (bi.op == Op::None || bi.bp < minBp || (bi.op == Op::In && p.noIn))
            break;
        Op op = bi.op;
        const bool bareUnary =
            lhs->kind == Ast::Unary || lhs->kind == Ast::Delete || (lhs->kind == Ast::OptChain && lhs->boolVal);
        if (op == Op::Pow && bareUnary && lhs != p.parenExpr)
        {
            p.Fail("a unary operand of '**' needs parentheses");
            return nullptr;
        }
        // ECMA-262 13.13: `??` does not mix with `&&` / `||` without parentheses.
        // It binds loosest, so only its own operands can be the other kind.
        const bool badMix = op == Op::Nullish && IsBareAndOr(p, lhs);
        p.Adv();
        AstNode* rhs = nullptr;
        if (op == Op::Pow)
        {
            ParseRecurseGuard recurseGuard(p); // right-associative: one level per operator
            if (ParseStackExhausted(p))
                return nullptr;
            rhs = ParseBinary(p, kPowBp);
        }
        else
        {
            rhs = ParseBinary(p, bi.bp + 1);
        }
        if (!p.ok)
            return nullptr;
        if (badMix || (op == Op::Nullish && IsBareAndOr(p, rhs)))
        {
            p.Fail("mixing '&&' or '||' with the nullish operator needs parentheses");
            return nullptr;
        }
        bool logical = (op == Op::And || op == Op::Or || op == Op::Nullish);
        AstNode* n = p.arena.New<AstNode>();
        if (!n)
        {
            p.Fail("out of memory");
            return nullptr;
        }
        n->kind = logical ? Ast::Logical : Ast::Binary;
        n->op = op;
        n->a = lhs;
        n->b = rhs;
        lhs = n;
    }
    return lhs;
}

AstNode* ParseTernary(Parser& p)
{
    AstNode* cond = ParseBinary(p, 1);
    if (!p.ok)
        return nullptr;
    if (p.Is(Tok::Question))
    {
        ParseRecurseGuard recurseGuard(p);
        if (ParseStackExhausted(p))
            return nullptr;
        p.Adv();
        AstNode* n = p.Node(Ast::Ternary);
        if (!n)
            return nullptr;
        n->a = cond;
        n->b = ParseAssign(p);
        p.Expect(Tok::Colon, "expected ':' in ternary");
        n->c = ParseAssign(p);
        return n;
    }
    return cond;
}

Op AssignOpOf(Tok k)
{
    switch (k)
    {
    case Tok::Assign:
        return Op::AssignPlain;
    case Tok::PlusEq:
        return Op::AssignAdd;
    case Tok::MinusEq:
        return Op::AssignSub;
    case Tok::StarEq:
        return Op::AssignMul;
    case Tok::SlashEq:
        return Op::AssignDiv;
    case Tok::PercentEq:
        return Op::AssignMod;
    case Tok::StarStarEq:
        return Op::AssignPow;
    case Tok::AmpEq:
        return Op::AssignBitAnd;
    case Tok::PipeEq:
        return Op::AssignBitOr;
    case Tok::CaretEq:
        return Op::AssignBitXor;
    case Tok::ShlEq:
        return Op::AssignShl;
    case Tok::ShrEq:
        return Op::AssignShr;
    case Tok::UShrEq:
        return Op::AssignUShr;
    case Tok::AndAndEq:
        return Op::AssignAnd;
    case Tok::OrOrEq:
        return Op::AssignOr;
    case Tok::NullishEq:
        return Op::AssignNullish;
    default:
        return Op::None;
    }
}

// `yield`, `yield a`, `yield* a`. The operand must start on the same line.
AstNode* ParseYield(Parser& p)
{
    ParseRecurseGuard recurseGuard(p);
    if (ParseStackExhausted(p))
        return nullptr;
    AstNode* n = p.Node(Ast::Yield);
    if (!n)
        return nullptr;
    p.Adv();
    if (p.Cur().newlineBefore)
        return n;
    n->boolVal = p.Accept(Tok::Star);
    switch (p.Kind())
    {
    case Tok::RParen:
    case Tok::RBracket:
    case Tok::RBrace:
    case Tok::Comma:
    case Tok::Semicolon:
    case Tok::Colon:
    case Tok::TemplateExprEnd:
    case Tok::KwIn:
    case Tok::Eof:
        if (n->boolVal)
            p.Fail("expected expression after 'yield*'");
        break;
    default:
        n->a = ParseAssign(p);
        break;
    }
    return p.ok ? n : nullptr;
}

AstNode* ParseAssign(Parser& p)
{
    if (p.inGenerator && IsWord(p.Cur(), "yield"))
        return ParseYield(p);
    AstNode* lhs = ParseTernary(p);
    if (!p.ok)
        return nullptr;
    Op aop = AssignOpOf(p.Kind());
    if (aop != Op::None)
    {
        ParseRecurseGuard recurseGuard(p);
        if (ParseStackExhausted(p))
            return nullptr;
        if (aop == Op::AssignPlain && (lhs->kind == Ast::ArrayLit || lhs->kind == Ast::ObjectLit))
        {
            AstNode* pattern = ToAssignPattern(p, lhs);
            if (!p.ok)
                return nullptr;
            p.Adv(); // '='
            AstNode* rhs = ParseAssign(p);
            if (!p.ok)
                return nullptr;
            return LowerAssignPatternExpr(p, pattern, rhs);
        }
        if (lhs->kind != Ast::Ident && lhs->kind != Ast::Member && lhs->kind != Ast::Index)
        {
            p.Fail("invalid assignment target");
            return nullptr;
        }
        AstNode* n = p.Node(Ast::Assign);
        if (!n)
            return nullptr;
        n->op = aop;
        n->a = lhs;
        p.Adv();
        n->b = ParseAssign(p); // right-assoc
        return n;
    }
    return lhs;
}

AstNode* ParseExpr(Parser& p)
{
    AstNode* first = ParseAssign(p);
    if (!p.ok || !p.Is(Tok::Comma))
        return first;
    // Comma operator: evaluate left to right, value of the last.
    NodeVec items;
    items.Push(p, first);
    while (p.ok && p.Accept(Tok::Comma))
        items.Push(p, ParseAssign(p));
    if (!p.ok)
        return nullptr;
    AstNode* seq = p.Node(Ast::Seq);
    if (!seq)
        return nullptr;
    seq->kidCount = items.n;
    seq->kids = items.Finish(p);
    return p.ok ? seq : nullptr;
}

// Statement-terminator handling (ASI-lite).
void ExpectSemi(Parser& p)
{
    if (p.Accept(Tok::Semicolon))
        return;
    // ASI: ok if next is '}', EOF, or began on a new line.
    if (p.Is(Tok::RBrace) || p.AtEnd() || p.Cur().newlineBefore)
        return;
    p.Fail("expected ';'");
}

// var/let/const declarator list. One plain declarator yields a VarDecl;
// several (or a destructuring one) yield a scope-less Block. Does NOT
// consume the terminator: the statement caller runs ExpectSemi, a for
// header expects an explicit ';' (ASI never applies inside for(;;)).
AstNode* ParseVarDeclList(Parser& p, u8 declKind)
{
    p.Adv(); // var/let/const
    NodeVec decls;
    for (;;)
    {
        if (p.Is(Tok::Ident))
        {
            const char* name = p.Cur().start;
            const u32 len = p.Cur().len;
            p.Adv();
            AstNode* init = nullptr;
            if (p.Accept(Tok::Assign))
            {
                init = ParseAssign(p);
                if (!p.ok)
                    return nullptr;
            }
            decls.Push(p, MkDecl(p, declKind, name, len, init));
        }
        else if (p.Is(Tok::LBracket) || p.Is(Tok::LBrace))
        {
            AstNode* pat = ParseBindingTarget(p);
            if (!p.ok)
                return nullptr;
            if (!p.Expect(Tok::Assign, "destructuring declaration requires an initializer"))
                return nullptr;
            AstNode* init = ParseAssign(p);
            if (!p.ok)
                return nullptr;
            LowerBinding(p, pat, init, false, declKind, decls);
        }
        else
        {
            p.Fail("expected variable name");
            return nullptr;
        }
        if (!p.ok)
            return nullptr;
        if (!p.Accept(Tok::Comma))
            break;
    }
    return MkSeqBlock(p, decls);
}

AstNode* ParseVarDecl(Parser& p, u8 declKind)
{
    AstNode* n = ParseVarDeclList(p, declKind);
    if (!p.ok)
        return nullptr;
    ExpectSemi(p);
    return n;
}

AstNode* ParseBlock(Parser& p)
{
    AstNode* blk = p.Node(Ast::Block);
    if (!blk)
        return nullptr;
    p.Expect(Tok::LBrace, "expected '{'");
    NodeVec stmts;
    while (!p.Is(Tok::RBrace) && !p.AtEnd() && p.ok)
        stmts.Push(p, ParseStatement(p));
    p.Expect(Tok::RBrace, "expected '}'");
    if (!p.ok)
        return nullptr;
    blk->kidCount = stmts.n;
    blk->kids = stmts.Finish(p);
    return p.ok ? blk : nullptr;
}

AstNode* ParseIf(Parser& p)
{
    AstNode* n = p.Node(Ast::If);
    if (!n)
        return nullptr;
    p.Adv();
    p.Expect(Tok::LParen, "expected '(' after if");
    n->a = ParseExpr(p);
    p.Expect(Tok::RParen, "expected ')'");
    n->b = ParseStatement(p);
    if (p.Is(Tok::KwElse))
    {
        p.Adv();
        n->c = ParseStatement(p);
    }
    return n;
}

AstNode* ParseWhile(Parser& p)
{
    AstNode* n = p.Node(Ast::While);
    if (!n)
        return nullptr;
    p.Adv();
    p.Expect(Tok::LParen, "expected '(' after while");
    n->a = ParseExpr(p);
    p.Expect(Tok::RParen, "expected ')'");
    ContCtxScope loopCtx(p, kContLoop);
    n->b = ParseStatement(p);
    return n;
}

// do S while (C);
//
// Lowered to   for (let %dw = true; %dw || C; %dw = false) S
// so the body runs once before C is first tested, `continue` lands on the
// update and then re-tests C, and `break` leaves the loop -- exactly the
// do-while control flow, on the existing For frame.
AstNode* ParseDoWhile(Parser& p)
{
    static const char kFirst[] = "%dw";
    AstNode* n = p.Node(Ast::For);
    if (!n)
        return nullptr;
    p.Adv(); // 'do'
    {
        ContCtxScope loopCtx(p, kContLoop);
        n->d = ParseStatement(p);
    }
    if (!p.ok)
        return nullptr;
    if (!p.Is(Tok::KwWhile))
    {
        p.Fail("expected 'while' after do body");
        return nullptr;
    }
    p.Adv();
    p.Expect(Tok::LParen, "expected '(' after while");
    AstNode* cond = ParseExpr(p);
    p.Expect(Tok::RParen, "expected ')'");
    if (!p.ok)
        return nullptr;
    // ES2015 11.9.1: the ';' after `do ... while (...)` is always optional.
    p.Accept(Tok::Semicolon);
    n->a = MkDecl(p, 1, kFirst, 3, MkBool(p, true));
    n->c = MkPair(p, Ast::Logical, Op::Or, MkIdent(p, kFirst, 3), cond);
    n->b = MkPair(p, Ast::Assign, Op::AssignPlain, MkIdent(p, kFirst, 3), MkBool(p, false));
    return p.ok ? n : nullptr;
}

// switch (D) { case A: ... case B: ... default: ... }
//
// Lowered to a single-pass For so `break` leaves the switch:
//
//   for (let %sd = D;;) {
//       let %sm = -1;                         // index of the entry clause
//       if (%sm < 0 && %sd === A) %sm = 0;    // one per `case`, source order,
//       if (%sm < 0 && %sd === B) %sm = 1;    //   tests stop at first match
//       if (%sm < 0) %sm = <default index, or clause count if none>;
//       if (%sm <= 0) <stmt of clause 0>      // one guard per statement, so
//       if (%sm <= 1) <stmt of clause 1>      //   fall-through is automatic
//       ...                                   //   and all clauses share one
//       break;                                //   scope like a real switch
//   }
//
// Function declarations inside a clause are kept as direct block children
// (unguarded) so the interpreter's block-entry hoisting still sees them.
// A `continue` in the body is rewritten by MakeContinue into
// `{ %scN = true; break; }`; the switch is then wrapped as
//   { let %scN = false; <the For above>; if (%scN) continue; }
// with that trailing continue issued in the ENCLOSING context (a real
// Continue under a loop, or the same rewrite again under an outer switch).
AstNode* ParseSwitch(Parser& p)
{
    static const char kDisc[] = "%sd";
    static const char kEntry[] = "%sm";
    // let + default-pick + break + (cases | statements) share one scratch
    // array the size of ParseBlock's, filled from both ends.
    constexpr u32 kSlots = 256;
    constexpr u32 kFixed = 3;

    AstNode* loop = p.Node(Ast::For);
    if (!loop)
        return nullptr;
    p.Adv(); // 'switch'
    p.Expect(Tok::LParen, "expected '(' after switch");
    AstNode* disc = ParseExpr(p);
    p.Expect(Tok::RParen, "expected ')'");
    p.Expect(Tok::LBrace, "expected '{' after switch (...)");
    if (!p.ok)
        return nullptr;

    // Hidden continue-flag name "%sc<depth>": unique along the lexical
    // nesting chain, so an inner switch's flag never shadows an outer one.
    char* cname = static_cast<char*>(p.arena.Alloc(16, 1));
    if (!cname)
    {
        p.Fail("out of memory");
        return nullptr;
    }
    u32 cnameLen = 0;
    cname[cnameLen++] = '%';
    cname[cnameLen++] = 's';
    cname[cnameLen++] = 'c';
    {
        char rev[10];
        u32 t = 0;
        u32 v = p.switchDepth;
        do
        {
            rev[t++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        } while (v != 0);
        while (t != 0)
            cname[cnameLen++] = rev[--t];
    }
    cname[cnameLen] = '\0';

    const u8 savedCtx = p.contCtx;
    const bool savedUsed = p.swContUsed;
    const char* const savedName = p.swContName;
    const u32 savedNameLen = p.swContNameLen;
    p.contCtx = kContSwitch;
    p.swContUsed = false;
    p.swContName = cname;
    p.swContNameLen = cnameLen;
    p.switchDepth++;

    AstNode* scratch[kSlots];
    u32 nStmts = 0; // guarded body statements: scratch[0 .. nStmts)
    u32 nCases = 0; // dispatch tests: scratch[kSlots-1] downward
    i64 clauseCount = 0;
    i64 defaultIdx = -1;
    i64 cur = -1; // clause the statements being parsed belong to
    while (p.ok && !p.Is(Tok::RBrace) && !p.AtEnd())
    {
        if (p.Is(Tok::KwCase))
        {
            if (nStmts + nCases + kFixed >= kSlots)
            {
                p.Fail("switch too large");
                break;
            }
            p.Adv();
            AstNode* test = ParseExpr(p);
            p.Expect(Tok::Colon, "expected ':' after case expression");
            if (!p.ok)
                break;
            cur = clauseCount++;
            AstNode* unmatched = MkPair(p, Ast::Binary, Op::Lt, MkIdent(p, kEntry, 3), MkInt(p, 0));
            AstNode* equal = MkPair(p, Ast::Binary, Op::StrictEq, MkIdent(p, kDisc, 3), test);
            scratch[kSlots - 1 - nCases] =
                MkIf(p, MkPair(p, Ast::Logical, Op::And, unmatched, equal), MkAssignStmt(p, kEntry, 3, MkInt(p, cur)));
            ++nCases;
        }
        else if (p.Is(Tok::KwDefault))
        {
            if (defaultIdx >= 0)
            {
                p.Fail("more than one default clause in switch");
                break;
            }
            p.Adv();
            p.Expect(Tok::Colon, "expected ':' after default");
            cur = clauseCount++;
            defaultIdx = cur;
        }
        else
        {
            if (cur < 0)
            {
                p.Fail("expected 'case' or 'default' in switch body");
                break;
            }
            if (nStmts + nCases + kFixed >= kSlots)
            {
                p.Fail("switch too large");
                break;
            }
            AstNode* st = ParseStatement(p);
            if (!p.ok || !st)
                break;
            if (st->kind == Ast::Function && st->str)
                scratch[nStmts++] = st; // hoisted declaration: stays a direct block child
            else
                scratch[nStmts++] = MkIf(p, MkPair(p, Ast::Binary, Op::Le, MkIdent(p, kEntry, 3), MkInt(p, cur)), st);
        }
    }
    const bool usedContinue = p.swContUsed;
    p.switchDepth--;
    p.contCtx = savedCtx;
    p.swContUsed = savedUsed;
    p.swContName = savedName;
    p.swContNameLen = savedNameLen;
    p.Expect(Tok::RBrace, "expected '}' to close switch");
    if (!p.ok)
        return nullptr;

    // Assemble: let, dispatch tests (source order), default pick, statements, break.
    const u32 total = nCases + nStmts + kFixed;
    AstNode* body = p.Node(Ast::Block);
    if (!body)
        return nullptr;
    body->kids = p.arena.NewArray<AstNode*>(total);
    if (!body->kids)
    {
        p.Fail("out of memory");
        return nullptr;
    }
    u32 k = 0;
    body->kids[k++] = MkDecl(p, 1, kEntry, 3, MkInt(p, -1));
    for (u32 i = 0; i < nCases; ++i)
        body->kids[k++] = scratch[kSlots - 1 - i];
    body->kids[k++] = MkIf(p, MkPair(p, Ast::Binary, Op::Lt, MkIdent(p, kEntry, 3), MkInt(p, 0)),
                           MkAssignStmt(p, kEntry, 3, MkInt(p, defaultIdx >= 0 ? defaultIdx : clauseCount)));
    for (u32 i = 0; i < nStmts; ++i)
        body->kids[k++] = scratch[i];
    body->kids[k++] = p.Node(Ast::Break);
    body->kidCount = k;

    loop->a = MkDecl(p, 1, kDisc, 3, disc);
    loop->d = body;
    if (!p.ok)
        return nullptr;
    if (!usedContinue)
        return loop;

    AstNode* wrap[3];
    wrap[0] = MkDecl(p, 1, cname, cnameLen, MkBool(p, false));
    wrap[1] = loop;
    wrap[2] = MkIf(p, MkIdent(p, cname, cnameLen), MakeContinue(p));
    AstNode* wrapped = MkBlock(p, wrap, 3);
    return p.ok ? wrapped : nullptr;
}

// True for the contextual keyword `of` (an ordinary identifier elsewhere).
bool IsOfWord(const Token& t)
{
    return t.kind == Tok::Ident && t.len == 2 && t.start[0] == 'o' && t.start[1] == 'f';
}

// for ([var|let|const] TARGET of E) S   /   for ([var|let|const] TARGET in E) S
//
// A ForOf / ForIn node run by its own interpreter frame (iterator
// protocol / key snapshot). TARGET is an identifier or a destructuring
// pattern; a pattern is bound to a hidden name and lowered into a body
// prologue (declarations, or assignments when there is no var/let/const).
// declKind 3 = assign to an existing binding (no declaration).
// `p` is positioned just after the '(' when called.
AstNode* ParseForInOf(Parser& p, bool hasDecl, u8 declKind)
{
    if (hasDecl)
        p.Adv(); // var / let / const
    AstNode* target = ParseBindingTarget(p);
    if (!p.ok)
        return nullptr;
    const bool isIn = p.Is(Tok::KwIn);
    p.Adv(); // 'in' / 'of'
    AstNode* src = nullptr;
    {
        NoInScope noIn(p, false);
        src = isIn ? ParseExpr(p) : ParseAssign(p);
    }
    p.Expect(Tok::RParen, "expected ')'");
    if (!p.ok)
        return nullptr;
    AstNode* loop = p.Node(isIn ? Ast::ForIn : Ast::ForOf);
    if (!loop)
        return nullptr;
    AstNode* userBody = nullptr;
    {
        ContCtxScope loopCtx(p, kContLoop);
        userBody = ParseStatement(p);
    }
    if (!p.ok)
        return nullptr;
    loop->a = src;
    if (target->kind == Ast::Ident)
    {
        loop->str = target->str;
        loop->strLen = target->strLen;
        loop->declKind = hasDecl ? declKind : 3;
        loop->d = userBody;
        return loop;
    }
    u32 hl = 0;
    const char* h = MkTmpName(p, hl);
    loop->str = h;
    loop->strLen = hl;
    loop->declKind = 1;
    NodeVec body;
    LowerBinding(p, target, MkIdent(p, h, hl), !hasDecl, hasDecl ? declKind : 1, body);
    body.Push(p, userBody);
    loop->d = MkBlock(p, body.data, body.n);
    return p.ok ? loop : nullptr;
}

// Offset (from p.pos) of the token after a balanced [..] / {..} group
// starting at offset `at`, or 0 if unbalanced.
u32 SkipBalanced(const Parser& p, u32 at)
{
    u32 depth = 0;
    for (u32 i = p.pos + at; i < p.n; ++i)
    {
        const Tok k = p.t[i].kind;
        if (k == Tok::LBracket || k == Tok::LBrace || k == Tok::LParen)
            ++depth;
        else if (k == Tok::RBracket || k == Tok::RBrace || k == Tok::RParen)
        {
            if (depth == 0)
                return 0;
            if (--depth == 0)
                return i + 1 - p.pos;
        }
        else if (k == Tok::Eof)
            return 0;
    }
    return 0;
}

AstNode* ParseFor(Parser& p)
{
    p.Adv();
    p.Expect(Tok::LParen, "expected '(' after for");
    {
        // for-in / for-of: `[var|let|const] TARGET (in|of) ...` where TARGET
        // is an identifier or a balanced [..] / {..} pattern.
        const bool hasDecl = p.Is(Tok::KwVar) || p.Is(Tok::KwLet) || p.Is(Tok::KwConst);
        const u8 dk = static_cast<u8>(p.Is(Tok::KwVar) ? 0u : (p.Is(Tok::KwLet) ? 1u : 2u));
        const u32 at = hasDecl ? 1u : 0u;
        u32 after = 0;
        const Tok k0 = p.Peek(at).kind;
        if (k0 == Tok::Ident)
            after = at + 1;
        else if (k0 == Tok::LBracket || k0 == Tok::LBrace)
            after = SkipBalanced(p, at);
        if (p.ok && after != 0 && (p.Peek(after).kind == Tok::KwIn || IsOfWord(p.Peek(after))))
            return ParseForInOf(p, hasDecl, dk);
    }
    AstNode* n = p.Node(Ast::For);
    if (!n)
        return nullptr;
    // init (no `in` operator here; explicit ';' required -- no ASI)
    if (p.Is(Tok::Semicolon))
    {
        p.Adv();
    }
    else if (p.Is(Tok::KwVar) || p.Is(Tok::KwLet) || p.Is(Tok::KwConst))
    {
        const u8 dk = static_cast<u8>(p.Is(Tok::KwVar) ? 0u : (p.Is(Tok::KwLet) ? 1u : 2u));
        {
            NoInScope noIn(p, true);
            n->a = ParseVarDeclList(p, dk);
        }
        p.Expect(Tok::Semicolon, "expected ';' in for");
    }
    else
    {
        AstNode* e = nullptr;
        {
            NoInScope noIn(p, true);
            e = ParseExpr(p);
        }
        AstNode* es = p.Node(Ast::ExprStmt);
        if (es)
            es->a = e;
        n->a = es;
        p.Expect(Tok::Semicolon, "expected ';' in for");
    }
    // cond
    if (!p.Is(Tok::Semicolon))
        n->c = ParseExpr(p);
    p.Expect(Tok::Semicolon, "expected ';' in for");
    // update
    if (!p.Is(Tok::RParen))
        n->b = ParseExpr(p);
    p.Expect(Tok::RParen, "expected ')'");
    ContCtxScope loopCtx(p, kContLoop);
    n->d = ParseStatement(p);
    return n;
}

// try { ... } catch (e) { ... } finally { ... }
// At least one of catch / finally is required. The catch binding is a single
// identifier; the binding is optional (ES2019 `catch {}` is accepted, leaving
// the binding null).
AstNode* ParseTry(Parser& p)
{
    AstNode* n = p.Node(Ast::Try);
    if (!n)
        return nullptr;
    p.Adv(); // 'try'
    n->a = ParseBlock(p);
    if (!p.ok)
        return nullptr;
    if (p.Is(Tok::KwCatch))
    {
        p.Adv();
        // ES2019 optional-binding `catch { ... }`: a `catch` immediately
        // followed by `{` has no binding — leave n->str null and parse the
        // block directly (no parens). Otherwise take the `catch (ident)` path.
        AstNode* catchPat = nullptr;
        if (!p.Is(Tok::LBrace))
        {
            p.Expect(Tok::LParen, "expected '(' after catch");
            AstNode* target = ParseBindingTarget(p);
            if (!p.ok)
                return nullptr;
            if (target->kind == Ast::Ident)
            {
                n->str = target->str;
                n->strLen = target->strLen;
            }
            else
            {
                // catch ({ message }) -- bind a hidden name, destructure it
                // at the top of the catch block.
                u32 hl = 0;
                n->str = MkTmpName(p, hl);
                n->strLen = hl;
                catchPat = target;
            }
            p.Expect(Tok::RParen, "expected ')' after catch binding");
            if (!p.ok)
                return nullptr;
        }
        n->b = ParseBlock(p);
        if (!p.ok)
            return nullptr;
        if (catchPat)
        {
            NodeVec body;
            LowerBinding(p, catchPat, MkIdent(p, n->str, n->strLen), false, 1, body);
            for (u32 i = 0; i < n->b->kidCount; ++i)
                body.Push(p, n->b->kids[i]);
            n->b = MkBlock(p, body.data, body.n);
            if (!p.ok)
                return nullptr;
        }
    }
    if (p.Is(Tok::KwFinally))
    {
        p.Adv();
        n->c = ParseBlock(p);
        if (!p.ok)
            return nullptr;
    }
    if (!n->b && !n->c)
    {
        p.Fail("missing catch or finally after try");
        return nullptr;
    }
    return n;
}

AstNode* ParseFunctionDecl(Parser& p, bool isAsync = false)
{
    AstNode* fn = ParseFunctionExpr(p, isAsync);
    if (!p.ok || !fn)
        return fn;
    if (!fn->str)
    {
        p.Fail("function declaration requires a name");
        return nullptr;
    }
    fn->fnUses &= static_cast<u8>(~kFnUsesSelfName); // bound in the enclosing scope instead
    return fn;                                       // interp treats a top-level/Block Function with a name as a decl
}

AstNode* ParseStatement(Parser& p)
{
    // SEC-007: bound statement-brace recursion (ParseBlock's 2 KiB frame) the
    // same way same guard, immune to the per-level byte-cost skew.
    ParseRecurseGuard recurseGuard(p);
    if (ParseStackExhausted(p))
        return nullptr;

    if (IsWord(p.Cur(), "async") && p.Peek(1).kind == Tok::KwFunction && !p.Peek(1).newlineBefore)
    {
        p.Adv();
        return ParseFunctionDecl(p, true);
    }
    switch (p.Kind())
    {
    case Tok::KwVar:
        return ParseVarDecl(p, 0);
    case Tok::KwLet:
        return ParseVarDecl(p, 1);
    case Tok::KwConst:
        return ParseVarDecl(p, 2);
    case Tok::LBrace:
        return ParseBlock(p);
    case Tok::KwIf:
        return ParseIf(p);
    case Tok::KwWhile:
        return ParseWhile(p);
    case Tok::KwFor:
        return ParseFor(p);
    case Tok::KwDo:
        return ParseDoWhile(p);
    case Tok::KwSwitch:
        return ParseSwitch(p);
    case Tok::KwFunction:
        return ParseFunctionDecl(p);
    case Tok::KwClass:
        return ParseClass(p, true);
    case Tok::KwTry:
        return ParseTry(p);
    case Tok::KwThrow:
    {
        AstNode* n = p.Node(Ast::Throw);
        if (!n)
            return nullptr;
        p.Adv();
        // `throw` requires an expression on the same line (no ASI-newline
        // before it); a bare `throw;` is a syntax error in real JS.
        if (p.Is(Tok::Semicolon) || p.Is(Tok::RBrace) || p.AtEnd() || p.Cur().newlineBefore)
        {
            p.Fail("expected expression after 'throw'");
            return nullptr;
        }
        n->a = ParseExpr(p);
        ExpectSemi(p);
        return n;
    }
    case Tok::KwReturn:
    {
        AstNode* n = p.Node(Ast::Return);
        if (!n)
            return nullptr;
        p.Adv();
        if (!p.Is(Tok::Semicolon) && !p.Is(Tok::RBrace) && !p.AtEnd() && !p.Cur().newlineBefore)
            n->a = ParseExpr(p);
        ExpectSemi(p);
        return n;
    }
    case Tok::KwBreak:
    case Tok::KwContinue:
    {
        const bool isBreak = p.Is(Tok::KwBreak);
        p.Adv();
        // [no LineTerminator here] before the label.
        if (p.Is(Tok::Ident) && !p.Cur().newlineBefore)
        {
            if (!LabelKnown(p, p.Cur().start, p.Cur().len))
            {
                p.Fail("undefined label");
                return nullptr;
            }
            AstNode* n = p.Node(isBreak ? Ast::Break : Ast::Continue);
            if (!n)
                return nullptr;
            n->str = p.Cur().start;
            n->strLen = p.Cur().len;
            p.Adv();
            ExpectSemi(p);
            return n;
        }
        ExpectSemi(p);
        return isBreak ? p.Node(Ast::Break) : MakeContinue(p);
    }
    case Tok::Semicolon:
    {
        // empty statement
        AstNode* n = p.Node(Ast::Block);
        p.Adv();
        return n;
    }
    default:
    {
        if (p.Is(Tok::Ident) && p.Peek(1).kind == Tok::Colon)
        {
            // LabelledStatement.
            const char* label = p.Cur().start;
            const u32 labelLen = p.Cur().len;
            if (LabelKnown(p, label, labelLen))
            {
                p.Fail("duplicate label");
                return nullptr;
            }
            if (p.labelCount >= Parser::kMaxLabels)
            {
                p.Fail("too many nested labels");
                return nullptr;
            }
            p.Adv();
            p.Adv();
            p.labelNames[p.labelCount] = label;
            p.labelLens[p.labelCount] = labelLen;
            p.labelCount++;
            AstNode* st = ParseStatement(p);
            p.labelCount--;
            if (!p.ok || !st)
                return nullptr;
            const bool isLoop =
                st->kind == Ast::For || st->kind == Ast::While || st->kind == Ast::ForOf || st->kind == Ast::ForIn;
            if (isLoop && !st->label)
            {
                st->label = label;
                st->labelLen = labelLen;
                return st;
            }
            AstNode* lab = p.Node(Ast::Labeled);
            if (!lab)
                return nullptr;
            lab->str = label;
            lab->strLen = labelLen;
            lab->a = st;
            return lab;
        }
        AstNode* n = p.Node(Ast::ExprStmt);
        if (!n)
            return nullptr;
        n->a = ParseExpr(p);
        ExpectSemi(p);
        return n;
    }
    }
}

} // namespace

ParseResult Parse(const TokenStream& toks, Arena& arena)
{
    ParseResult r{};
    Parser p{toks.tokens, toks.count, 0, arena, true, nullptr, 0, 0};

    AstNode* prog = arena.New<AstNode>();
    if (!prog)
    {
        r.ok = false;
        r.errMsg = "out of memory";
        return r;
    }
    prog->kind = Ast::Program;

    NodeVec stmts;
    while (!p.AtEnd() && p.ok)
        stmts.Push(p, ParseStatement(p));
    if (p.ok)
    {
        prog->kidCount = stmts.n;
        prog->kids = stmts.Finish(p);
    }
    if (!p.ok)
    {
        r.ok = false;
        r.errMsg = p.err;
        r.errLine = p.errLine;
        return r;
    }

    r.program = prog;
    r.ok = true;
    return r;
}

ParseResult ParseScript(const char* src, u32 len, Arena& arena, bool copySource)
{
    ParseResult r{};
    const u64 top = arena.TopMark();
    const u64 mark = arena.Mark();
    const u64 saved = arena.ScopeBegin();
    const char* text = src;
    if (copySource && len != 0)
    {
        char* own = static_cast<char*>(arena.Alloc(len, 1));
        if (own)
            memcpy(own, src, len);
        text = own;
    }
    if (text || len == 0)
    {
        const TokenStream toks = Lex(text, len, arena);
        if (toks.ok)
            r = Parse(toks, arena);
        else
        {
            r.errMsg = toks.errMsg;
            r.errLine = toks.errLine;
        }
    }
    else
    {
        r.errMsg = "out of memory for the script text";
    }
    arena.ReleaseTop(top);
    if (r.ok)
        arena.ScopeAbandon(saved);
    else
        arena.ScopeEnd(mark, saved);
    return r;
}

} // namespace duetos::web::js
