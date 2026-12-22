#pragma once

#include "util/types.h"

/*
 * DuetOS — kernel/web/js: lexer / tokenizer.
 *
 * Hand-written scanner producing a flat token stream the Pratt parser
 * consumes. Handles:
 *   - numbers: decimal int/float (1, 3.14, .5, 1e3), 0xFF, 0o17, 0b101,
 *     `_` separators
 *   - strings: single/double quoted with \n \t \r \v \f \\ \' \" \0 \xHH
 *     \uXXXX \u{...} and line continuations
 *   - identifiers + keywords
 *   - operators / punctuation (full set the parser needs)
 *   - // line and /-* block comments *-/
 *   - ASI-lite: each token records whether a newline preceded it, so
 *     the parser can insert semicolons at statement boundaries.
 *
 * Template literals (backtick) are supported: `text${expr}more` lexes
 * into TemplateStr / TemplateExprStart / TemplateExprEnd pieces the
 * parser folds into a string-concat tree (or, for a tagged template, a
 * call carrying the cooked + raw strings). A TemplateStr token's
 * start/len is the RAW source slice; strData/strLen the cooked text.
 * Identifiers accept non-ASCII code points and `\uXXXX` / `\u{...}`
 * escapes (decoded into the arena). The ID_Start/ID_Continue test is a
 * compact range table, not the full UCD: every non-ASCII code point is
 * an identifier character EXCEPT whitespace, line terminators and the
 * punctuation / symbol / arrow / box-drawing / dingbat / emoji blocks
 * (see IsUnicodeIdChar). Unicode Zs whitespace and U+FEFF are trivia.
 * Regex literals (`/pattern/flags`) ARE lexed: a `/` starts a regex only
 * where an expression is expected (statement start, or after `(` `,` `=`
 * `:` `[` `{` `;` `return` `typeof`, an operator, etc.) — NOT after an
 * identifier / number / `)` / `]`, where `/` is the division operator.
 * ASI follows ES2023 §12.10: a `;` is inserted before `}`, at EOF and
 * where the offending token follows a line terminator (Token::
 * newlineBefore), never inside a for(;;) header, and the restricted
 * productions (`return`/`throw`/`break`/`continue` + label, postfix
 * `++`/`--`, arrow `=>`) honour [no LineTerminator here]. The parser
 * applies the rule (ExpectSemi); the lexer only records newlines.
 */

namespace duetos::web::js
{

enum class Tok : u8
{
    Eof = 0,
    Error,

    Number,
    String,
    Ident,
    Regex, // /pattern/flags — strData/strLen = pattern; the flags end the source slice

    // Template-literal pieces. A `…${…}…` literal lexes to:
    //   TemplateStr (head, cooked) [ TemplateExprStart <expr tokens>
    //   TemplateExprEnd TemplateStr (middle/tail, cooked) ]*
    // The parser folds the chunks + interpolations into a string-concat
    // tree. A plain `…` (no interpolation) is a single TemplateStr.
    TemplateStr,       // cooked literal chunk (strData/strLen)
    TemplateExprStart, // begins a ${ … } interpolation
    TemplateExprEnd,   // ends a ${ … } interpolation

    // keywords
    KwVar,
    KwLet,
    KwConst,
    KwFunction,
    KwReturn,
    KwIf,
    KwElse,
    KwWhile,
    KwFor,
    KwBreak,
    KwContinue,
    KwTrue,
    KwFalse,
    KwNull,
    KwUndefined,
    KwTypeof,
    KwIn,
    KwNew, // `new Ctor(args)` — native ctors (Date); see ParseUnary
    KwTry,
    KwCatch,
    KwFinally,
    KwThrow,
    KwDo,     // do-while (lowered by the parser onto For)
    KwSwitch, // switch / case / default (lowered by the parser)
    KwCase,
    KwClass,
    KwExtends,
    KwSuper,
    KwInstanceof,
    KwVoid,
    KwDelete,
    KwDefault, // LAST keyword: IsIdentName in parser.cpp ranges KwVar..KwDefault

    // punctuation / operators
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
    Colon,
    Dot,
    Question, // ?
    Arrow,    // =>
    Ellipsis, // ... (spread / rest)

    Assign,    // =
    PlusEq,    // +=
    MinusEq,   // -=
    StarEq,    // *=
    SlashEq,   // /=
    PercentEq, // %=

    Plus,
    Minus,
    Star,
    Slash,
    Percent,

    PlusPlus,   // ++
    MinusMinus, // --

    EqEq,    // ==
    NotEq,   // !=
    EqEqEq,  // ===
    NotEqEq, // !==
    Lt,
    Gt,
    LtEq,
    GtEq,

    AndAnd, // &&
    OrOr,   // ||
    Not,    // !

    Amp,      // &
    Pipe,     // |
    Caret,    // ^
    Tilde,    // ~
    Shl,      // <<
    Shr,      // >>
    UShr,     // >>>
    StarStar, // **

    AmpEq,      // &=
    PipeEq,     // |=
    CaretEq,    // ^=
    ShlEq,      // <<=
    ShrEq,      // >>=
    UShrEq,     // >>>=
    StarStarEq, // **=

    Nullish,   // ??
    NullishEq, // ??=
    AndAndEq,  // &&=
    OrOrEq,    // ||=

    QuestionDot, // ?.
};

// Kept to 32 bytes: a script's whole token array sits in the page's small JS
// arena next to the syntax tree while it is being parsed.
struct Token
{
    // Source slice [start, start+len): the raw text of the token. An escaped
    // identifier points at its decoded arena copy instead.
    const char* start;
    union
    {
        // Number with numIsInt: the value. Fractional numbers are converted by
        // the parser from the raw slice (soft-float path).
        i64 numI;
        // String / TemplateStr: decoded text (a source slice when it has no
        // escapes, so NOT NUL-terminated). Regex: the raw pattern body.
        const char* strData;
    };
    u32 len;
    u32 strLen;
    u32 line;
    Tok kind;
    bool newlineBefore; // for ASI
    bool numIsInt;
};
static_assert(sizeof(Token) <= 32);

// A Regex token's trailing flags: what follows the closing slash.
inline const char* RegexFlags(const Token& t)
{
    return t.start + t.strLen + 2u;
}
inline u32 RegexFlagsLen(const Token& t)
{
    return t.len - t.strLen - 2u;
}

// Tokenize the whole source up-front into an array of the exact size at the
// TOP end of the arena (Arena::AllocTop): whoever calls Lex releases it when
// parsing is done (ParseScript in parser.cpp). Token text points into `src`,
// which must outlive the tokens and the syntax tree built from them. On a
// lexical error `ok` is false and errMsg / errLine say why.
class Arena;

struct TokenStream
{
    Token* tokens;
    u32 count;
    bool ok;
    const char* errMsg;
    u32 errLine;
};

TokenStream Lex(const char* src, u32 len, Arena& arena);

} // namespace duetos::web::js
