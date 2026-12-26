#pragma once

#include "util/types.h"
#include "web/js/value.h"

/*
 * DuetOS — kernel/web/js: AST node model + parser entry point.
 *
 * One tagged AstNode struct covers every node kind (a discriminated
 * union over child pointers). Nodes are arena-allocated; children are
 * pointers into the same arena. The tree-walking interpreter
 * (interp.cpp) consumes it directly.
 */

namespace duetos::web::js
{

class Arena;

enum class Ast : u8
{
    // expressions
    NumberLit,
    StringLit,
    RegexLit, // /pattern/flags — str/strLen = pattern, reFlags/reFlagsLen = flags
    BoolLit,
    NullLit,
    UndefinedLit,
    Ident,
    ArrayLit,  // a[] = children list
    ObjectLit, // keys[] / children[] pairs
    Unary,     // op + operand   (+ - ! typeof)
    Update,    // ++ / -- : a=lvalue operand, op=Add/Sub, boolVal=prefix?
    Binary,    // op + lhs + rhs (arith/compare/equality)
    Logical,   // && || ??  (short-circuit)
    Assign,    // op + target(lhs) + value(rhs)
    Ternary,   // cond ? a : b
    Member,    // obj.prop          (lhs=obj, name=prop)
    Index,     // obj[expr]         (lhs=obj, rhs=expr)
    Template,  // `a${x}b`: keys[]=cooked chunks, kids[]=interp exprs
               //   (kidCount interps, kidCount+1 chunks)
    Call,      // callee + args[]
    Function,  // function expr/decl: params[] + body block
    Arrow,     // arrow: params[] + body (block OR expression)

    // statements
    VarDecl,  // kind (var/let/const) + name + init(optional)
    ExprStmt, // expression statement
    Block,    // children[] = statements
    If,       // cond + thenS + elseS(optional)
    While,    // cond + body
    For,      // init + cond + update + body
    Return,   // arg(optional)
    Break,
    Continue,
    Try,     // a=try block, b=catch block(opt), c=finally block(opt);
             //   str/strLen = catch binding name (null => no binding)
    Throw,   // a=argument expression
    Program, // top-level: children[] = statements

    // ---- ES2015+ additions (appended so earlier tags keep their values) ----
    Seq,         // comma operator: kids[] evaluated in order, value of the last
    Spread,      // `...a` inside an array literal / call args / object literal;
                 //   as a function parameter it is the rest parameter (a = Ident)
    Hole,        // array-literal elision `[a, , b]` (evaluates to undefined)
    SuperCall,   // `super(args)` in a derived constructor: kids[] = args
    Class,       // class decl/expr: str = name (nullable), a = heritage (nullable),
                 //   b = constructor Function node, kids[] = ClassMember nodes,
                 //   boolVal = declaration (binds str in the enclosing scope)
    ClassMember, // str/strLen = static key, a = computed key expr (nullable),
                 //   b = Function (method/get/set) or field initializer (nullable),
                 //   declKind: 0 method, 1 getter, 2 setter, 3 field; boolVal = static
    TemplateObj, // tagged-template strings object: keys[] = cooked chunks,
                 //   kids[] = StringLit raw chunks (same count)
    ForOf,       // for (<decl> name of a) d   -- str = binding, declKind 0/1/2 or
    ForIn,       //   3 = assign to an existing binding; a = iterable/object, d = body
    Labeled,     // str = label, a = labelled (non-loop) statement
    ArrayPat,    // parser-internal destructuring patterns (lowered before the
    ObjectPat,   //   interpreter sees them; never evaluated)
    Delete,      // delete a  (a = Member / Index / other)
    // A whole `a?.b.c(d)` chain (a = its last link). A Member / Index / Call
    // link with op == Optional ends the chain when its object is null or
    // undefined; the result is then undefined, or true for `delete` (boolVal).
    OptChain,
    Yield, // `yield a` (a nullable); boolVal: `yield* a`. Only in a generator body.
    Await, // `await a`. Only in an async function body.
};

// Operator tag shared by Unary/Binary/Logical/Assign.
enum class Op : u8
{
    None,
    // unary
    Pos,
    Neg,
    NotOp,
    Typeof,
    // binary arith
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    // compare
    Lt,
    Gt,
    Le,
    Ge,
    // equality
    EqEq,
    NotEq,
    StrictEq,
    StrictNotEq,
    // logical
    And,
    Or,
    // assign flavours
    AssignPlain,
    AssignAdd,
    AssignSub,
    AssignMul,
    AssignDiv,
    AssignMod,
    // ES2015+ additions
    In,         // binary `in`
    Instanceof, // binary `instanceof`
    Void,       // unary `void`
    BitNot,     // unary `~`
    Pow,        // `**`
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,  // `>>`, sign-propagating
    UShr, // `>>>`
    AssignPow,
    AssignBitAnd,
    AssignBitOr,
    AssignBitXor,
    AssignShl,
    AssignShr,
    AssignUShr,
    Nullish,   // `??`
    AssignAnd, // `&&=`, `||=` and `??=` write only when the
    AssignOr,  // right-hand side is evaluated
    AssignNullish,
    Optional, // marks a `?.` link inside an OptChain
};

// AstNode::fnUses. Set when the name occurs anywhere in the function outside
// a nested non-arrow function, as a name or a property: a function that never
// spells it does not pay for the binding.
inline constexpr u8 kFnUsesArguments = 1;
// A function expression that spells its own name (here nested functions count).
inline constexpr u8 kFnUsesSelfName = 2;
// `function*` and `async function` / async arrow / async method. A call of
// such a function runs its body as a coroutine (interp.h, Coroutine).
inline constexpr u8 kFnIsGenerator = 4;
inline constexpr u8 kFnIsAsync = 8;

struct AstNode
{
    Ast kind;
    Op op;
    // literal payloads
    bool numIsInt;
    bool boolVal;
    u32 line;
    i64 numI;
    Sf64 numF;
    const char* str; // ident name / string-lit value / object key text / regex pattern
    u32 strLen;

    // RegexLit: the trailing flag characters (g/i/m).
    const char* reFlags;
    u32 reFlagsLen;

    // child links (reused per node kind — see comments above)
    AstNode* a; // lhs / cond / callee / obj / operand / init / target
    AstNode* b; // rhs / then / value / index-expr / update
    AstNode* c; // else / for-cond
    AstNode* d; // for-body

    // variadic children (statements, args, array elems, params)
    AstNode** kids;
    u32 kidCount;

    // object literal: parallel key arrays alongside kids[] = values.
    // When keyExprs && keyExprs[i] != nullptr, the key is a computed
    // property expression `[expr]` evaluated at runtime (supporting
    // Symbol keys such as `[Symbol.toPrimitive]`).
    const char** keys;
    u32* keyLens;
    AstNode** keyExprs;

    // VarDecl flavour: 0 var, 1 let, 2 const. Function: 3 = method /
    // getter / setter (not constructible). Block: see boolVal.
    u8 declKind;

    // Function: kFnUses* bits.
    u8 fnUses;

    // Loop label (For / While / ForOf / ForIn) for labelled
    // break/continue; Break/Continue carry their target label in str.
    const char* label;
    u32 labelLen;

    // ArrayPat / ObjectPat: per-element default initializer (nullable).
    AstNode** defaults;

    // Block: boolVal == true marks a scope-less statement list (a
    // multi-declarator `let a, b` or a lowered destructuring declaration)
    // whose bindings land in the ENCLOSING scope.
    // Member / Index: boolVal == true marks a `super.x` / `super[x]` ref
    // (method calls through it keep the current `this`).
    // ObjectLit: boolVal == true when a CoverInitializedName (`{a = 1}`)
    // was parsed; evaluating it as a value is a SyntaxError.
    // ObjectLit entry kinds live in `entryKinds` (kObjEntry*).
    u8* entryKinds;
};

// ObjectLit per-entry kind (AstNode::entryKinds; null array == all plain).
inline constexpr u8 kObjEntryValue = 0;
inline constexpr u8 kObjEntryGetter = 1;
inline constexpr u8 kObjEntrySetter = 2;
inline constexpr u8 kObjEntrySpread = 3;
inline constexpr u8 kObjEntryProto = 4; // `__proto__: v` sets [[Prototype]]

// Parse a token stream into a Program node. On error, returns nullptr
// and fills *errMsg/*errLine.
struct ParseResult
{
    AstNode* program;
    bool ok;
    const char* errMsg;
    u32 errLine;
};

ParseResult Parse(const struct TokenStream& toks, Arena& arena);

// Lex and parse one script. The tokens are released before this returns, and
// a script that is rejected leaves nothing in the arena. The tree points into
// the source text; pass `copySource` when that text may change or go away
// while the tree lives (a page can rewrite its own <script> element).
ParseResult ParseScript(const char* src, u32 len, Arena& arena, bool copySource);

} // namespace duetos::web::js
