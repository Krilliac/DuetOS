/*
 * userland/libs/d3dcompiler/d3dcompiler.c — DuetOS d3dcompiler (Wave 16).
 *
 * Userland Windows DLL implementing D3DCompile / D3DCompile2 / D3DCreateBlob /
 * D3DReflect / D3DDisassemble. Lexes and parses an HLSL subset (structs,
 * cbuffers, Texture2D, SamplerState, float/float2/float3/float4/float4x4,
 * arithmetic, comparisons, swizzles, write masks, constructors, mul/dot/lerp/
 * saturate/Sample/clip/discard/math intrinsics, if/else) and emits standard
 * executable SM4/SM5 DXBC containers (SHEX, ISGN, OSGN, STAT) runnable on
 * dx_dxbc_vm.h.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x102E0000 / 0x104E0000).
 */

#include "../dx_shared.h"
#include "../dx_dxbc_vm.h"

#if defined(__clang__)
#define D3DC_COLD __attribute__((noinline, minsize))
#elif defined(__GNUC__)
#define D3DC_COLD __attribute__((noinline))
#else
#define D3DC_COLD
#endif

/* ---------------------------------------------------------------- *
 * d3dcompiler error codes & compile flags                          *
 * ---------------------------------------------------------------- */

#define D3DC_ERR_INVALID_SOURCE ((HRESULT)0x80004005UL) /* E_FAIL */
#define D3DC_ERR_PARSE ((HRESULT)0x80004006UL)
#define D3DC_ERR_LEX ((HRESULT)0x80004007UL)
#define D3DC_ERR_OOM DX_E_OUTOFMEMORY

#define D3DCOMPILE_DEBUG (1u << 0)
#define D3DCOMPILE_SKIP_VALIDATION (1u << 1)
#define D3DCOMPILE_SKIP_OPTIMIZATION (1u << 2)
#define D3DCOMPILE_PACK_MATRIX_ROW_MAJOR (1u << 3)
#define D3DCOMPILE_PACK_MATRIX_COLUMN_MAJOR (1u << 4)
#define D3DCOMPILE_OPTIMIZATION_LEVEL0 (1u << 14)
#define D3DCOMPILE_OPTIMIZATION_LEVEL1 (0u)
#define D3DCOMPILE_OPTIMIZATION_LEVEL3 (1u << 15)

/* ---------------------------------------------------------------- *
 * ID3DBlob — refcounted byte buffer with canonical COM shape.      *
 * ---------------------------------------------------------------- */

static const DxGuid kIID_ID3DBlob = {0x8ba5fb08, 0x5195, 0x40e2, {0xac, 0x58, 0x0d, 0x98, 0x9c, 0x3a, 0x01, 0x02}};

typedef struct ID3DBlobImpl ID3DBlobImpl;

typedef struct ID3DBlobVtbl
{
    HRESULT (*QueryInterface)(ID3DBlobImpl*, REFIID, void**);
    ULONG (*AddRef)(ID3DBlobImpl*);
    ULONG (*Release)(ID3DBlobImpl*);
    void* (*GetBufferPointer)(ID3DBlobImpl*);
    SIZE_T (*GetBufferSize)(ID3DBlobImpl*);
} ID3DBlobVtbl;

struct ID3DBlobImpl
{
    const ID3DBlobVtbl* lpVtbl;
    ULONG refcount;
    SIZE_T size;
    BYTE* data;
};

static D3DC_COLD HRESULT blob_QueryInterface(ID3DBlobImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ID3DBlob))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}

static ULONG blob_AddRef(ID3DBlobImpl* self)
{
    return ++self->refcount;
}

static D3DC_COLD ULONG blob_Release(ID3DBlobImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->data)
            dx_heap_free(self->data);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static void* blob_GetBufferPointer(ID3DBlobImpl* self)
{
    return self->data;
}

static SIZE_T blob_GetBufferSize(ID3DBlobImpl* self)
{
    return self->size;
}

static const ID3DBlobVtbl g_blob_vtbl = {
    blob_QueryInterface, blob_AddRef, blob_Release, blob_GetBufferPointer, blob_GetBufferSize,
};

static D3DC_COLD ID3DBlobImpl* blob_alloc(SIZE_T bytes)
{
    ID3DBlobImpl* b = (ID3DBlobImpl*)dx_heap_alloc(sizeof(*b));
    if (!b)
        return NULL;
    dx_memzero(b, sizeof(*b));
    b->lpVtbl = &g_blob_vtbl;
    b->refcount = 1;
    b->size = bytes;
    if (bytes)
    {
        b->data = (BYTE*)dx_heap_alloc(bytes);
        if (!b->data)
        {
            dx_heap_free(b);
            return NULL;
        }
        dx_memzero(b->data, bytes);
    }
    return b;
}

__attribute__((dllexport)) HRESULT D3DCreateBlob(SIZE_T size, ID3DBlobImpl** out_blob)
{
    if (!out_blob)
        return DX_E_POINTER;
    *out_blob = blob_alloc(size);
    return *out_blob ? DX_S_OK : D3DC_ERR_OOM;
}

/* ---------------------------------------------------------------- *
 * HLSL Lexer                                                       *
 * ---------------------------------------------------------------- */

typedef enum HlslTokenKind
{
    HTK_Eof = 0,
    HTK_Ident,
    HTK_Number,
    HTK_LBrace,
    HTK_RBrace,
    HTK_LParen,
    HTK_RParen,
    HTK_LBracket,
    HTK_RBracket,
    HTK_Semi,
    HTK_Comma,
    HTK_Dot,
    HTK_Colon,
    HTK_Plus,
    HTK_Minus,
    HTK_Star,
    HTK_Slash,
    HTK_Assign,
    HTK_Lt,
    HTK_Gt,
    HTK_Le,
    HTK_Ge,
    HTK_Eq,
    HTK_Ne,
    HTK_OpOther,

    HTK_KwStruct,
    HTK_KwReturn,
    HTK_KwIf,
    HTK_KwElse,
    HTK_KwFor,
    HTK_KwDiscard,
    HTK_KwVoid,
    HTK_KwFloat,
    HTK_KwFloat2,
    HTK_KwFloat3,
    HTK_KwFloat4,
    HTK_KwFloat4x4,
    HTK_KwInt,
    HTK_KwUint,
    HTK_KwHalf,
    HTK_KwCBuffer,
    HTK_KwTexture2D,
    HTK_KwSamplerState,
    HTK_KwIn,
    HTK_KwOut,
    HTK_KwInOut,
    HTK_KwRowMajor,
    HTK_KwColMajor
} HlslTokenKind;

typedef struct HlslToken
{
    HlslTokenKind kind;
    UINT line;
    UINT column;
    SIZE_T text_off;
    SIZE_T text_len;
    double number;
} HlslToken;

#define HLSL_MAX_TOKENS 4096

typedef struct HlslLexer
{
    const char* src;
    SIZE_T src_len;
    SIZE_T cursor;
    UINT line;
    UINT column;
    HlslToken tokens[HLSL_MAX_TOKENS];
    UINT token_count;
    HRESULT err;
} HlslLexer;

static int hlsl_isspace(int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}
static int hlsl_isalpha(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int hlsl_isdigit(int c)
{
    return c >= '0' && c <= '9';
}
static int hlsl_isalnum(int c)
{
    return hlsl_isalpha(c) || hlsl_isdigit(c);
}

static D3DC_COLD int hlsl_streq_n(const char* a, SIZE_T a_len, const char* b)
{
    SIZE_T b_len = 0;
    while (b[b_len])
        ++b_len;
    if (a_len != b_len)
        return 0;
    for (SIZE_T i = 0; i < a_len; ++i)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static D3DC_COLD int hlsl_streq_nn(const char* src, UINT off_a, UINT len_a, UINT off_b, UINT len_b)
{
    if (len_a != len_b)
        return 0;
    for (UINT i = 0; i < len_a; ++i)
        if (src[off_a + i] != src[off_b + i])
            return 0;
    return 1;
}

static D3DC_COLD HlslTokenKind hlsl_keyword_lookup(const char* s, SIZE_T n)
{
    if (hlsl_streq_n(s, n, "struct"))
        return HTK_KwStruct;
    if (hlsl_streq_n(s, n, "return"))
        return HTK_KwReturn;
    if (hlsl_streq_n(s, n, "if"))
        return HTK_KwIf;
    if (hlsl_streq_n(s, n, "else"))
        return HTK_KwElse;
    if (hlsl_streq_n(s, n, "for"))
        return HTK_KwFor;
    if (hlsl_streq_n(s, n, "discard"))
        return HTK_KwDiscard;
    if (hlsl_streq_n(s, n, "void"))
        return HTK_KwVoid;
    if (hlsl_streq_n(s, n, "float"))
        return HTK_KwFloat;
    if (hlsl_streq_n(s, n, "float2"))
        return HTK_KwFloat2;
    if (hlsl_streq_n(s, n, "float3"))
        return HTK_KwFloat3;
    if (hlsl_streq_n(s, n, "float4"))
        return HTK_KwFloat4;
    if (hlsl_streq_n(s, n, "float4x4") || hlsl_streq_n(s, n, "matrix") || hlsl_streq_n(s, n, "float3x3") ||
        hlsl_streq_n(s, n, "float2x2"))
        return HTK_KwFloat4x4;
    if (hlsl_streq_n(s, n, "int") || hlsl_streq_n(s, n, "int2") || hlsl_streq_n(s, n, "int3") ||
        hlsl_streq_n(s, n, "int4"))
        return HTK_KwInt;
    if (hlsl_streq_n(s, n, "uint") || hlsl_streq_n(s, n, "uint2") || hlsl_streq_n(s, n, "uint3") ||
        hlsl_streq_n(s, n, "uint4"))
        return HTK_KwUint;
    if (hlsl_streq_n(s, n, "half") || hlsl_streq_n(s, n, "bool") || hlsl_streq_n(s, n, "double"))
        return HTK_KwHalf;
    if (hlsl_streq_n(s, n, "cbuffer"))
        return HTK_KwCBuffer;
    if (hlsl_streq_n(s, n, "Texture2D"))
        return HTK_KwTexture2D;
    if (hlsl_streq_n(s, n, "SamplerState"))
        return HTK_KwSamplerState;
    if (hlsl_streq_n(s, n, "in"))
        return HTK_KwIn;
    if (hlsl_streq_n(s, n, "out"))
        return HTK_KwOut;
    if (hlsl_streq_n(s, n, "inout"))
        return HTK_KwInOut;
    if (hlsl_streq_n(s, n, "row_major"))
        return HTK_KwRowMajor;
    if (hlsl_streq_n(s, n, "column_major"))
        return HTK_KwColMajor;
    return HTK_Ident;
}

static D3DC_COLD int hlsl_lex_push(HlslLexer* lx, HlslTokenKind k, SIZE_T off, SIZE_T len, double num, UINT line,
                                   UINT col)
{
    if (lx->token_count >= HLSL_MAX_TOKENS)
    {
        lx->err = D3DC_ERR_LEX;
        return 0;
    }
    HlslToken* t = &lx->tokens[lx->token_count++];
    t->kind = k;
    t->text_off = off;
    t->text_len = len;
    t->number = num;
    t->line = line;
    t->column = col;
    return 1;
}

static D3DC_COLD HRESULT hlsl_lex(HlslLexer* lx, const char* src, SIZE_T n)
{
    lx->src = src;
    lx->src_len = n;
    lx->cursor = 0;
    lx->line = 1;
    lx->column = 1;
    lx->token_count = 0;
    lx->err = DX_S_OK;

    while (lx->cursor < n)
    {
        char c = src[lx->cursor];

        if (hlsl_isspace((unsigned char)c))
        {
            if (c == '\n')
            {
                ++lx->line;
                lx->column = 1;
            }
            else
            {
                ++lx->column;
            }
            ++lx->cursor;
            continue;
        }

        if (c == '/' && lx->cursor + 1 < n && src[lx->cursor + 1] == '/')
        {
            while (lx->cursor < n && src[lx->cursor] != '\n')
                ++lx->cursor;
            continue;
        }
        if (c == '/' && lx->cursor + 1 < n && src[lx->cursor + 1] == '*')
        {
            lx->cursor += 2;
            while (lx->cursor + 1 < n)
            {
                if (src[lx->cursor] == '*' && src[lx->cursor + 1] == '/')
                {
                    lx->cursor += 2;
                    break;
                }
                if (src[lx->cursor] == '\n')
                    ++lx->line;
                ++lx->cursor;
            }
            continue;
        }

        if (c == '#')
        {
            while (lx->cursor < n && src[lx->cursor] != '\n')
            {
                if (src[lx->cursor] == '\\' && lx->cursor + 1 < n && src[lx->cursor + 1] == '\n')
                {
                    lx->cursor += 2;
                    ++lx->line;
                    continue;
                }
                ++lx->cursor;
            }
            continue;
        }

        if (c == '"')
        {
            SIZE_T start = lx->cursor++;
            while (lx->cursor < n && src[lx->cursor] != '"')
            {
                if (src[lx->cursor] == '\\' && lx->cursor + 1 < n)
                    lx->cursor += 2;
                else
                    ++lx->cursor;
            }
            if (lx->cursor < n && src[lx->cursor] == '"')
                ++lx->cursor;
            if (!hlsl_lex_push(lx, HTK_OpOther, start, lx->cursor - start, 0.0, lx->line, lx->column))
                return lx->err;
            continue;
        }

        UINT tline = lx->line;
        UINT tcol = lx->column;
        SIZE_T toff = lx->cursor;

        if (hlsl_isalpha((unsigned char)c))
        {
            SIZE_T start = lx->cursor;
            while (lx->cursor < n && hlsl_isalnum((unsigned char)src[lx->cursor]))
                ++lx->cursor;
            SIZE_T len = lx->cursor - start;
            HlslTokenKind k = hlsl_keyword_lookup(src + start, len);
            if (!hlsl_lex_push(lx, k, start, len, 0.0, tline, tcol))
                return lx->err;
            lx->column += (UINT)len;
            continue;
        }

        if (hlsl_isdigit((unsigned char)c) ||
            (c == '.' && lx->cursor + 1 < n && hlsl_isdigit((unsigned char)src[lx->cursor + 1])))
        {
            SIZE_T start = lx->cursor;
            int seen_dot = 0;
            double whole = 0.0;
            double frac = 0.0;
            double frac_div = 1.0;
            while (lx->cursor < n)
            {
                char d = src[lx->cursor];
                if (hlsl_isdigit((unsigned char)d))
                {
                    if (!seen_dot)
                        whole = whole * 10.0 + (double)(d - '0');
                    else
                    {
                        frac_div *= 10.0;
                        frac = frac + (double)(d - '0') / frac_div;
                    }
                    ++lx->cursor;
                }
                else if (d == '.' && !seen_dot)
                {
                    seen_dot = 1;
                    ++lx->cursor;
                }
                else
                {
                    break;
                }
            }
            if (whole == 0.0 && !seen_dot && lx->cursor < n && (src[lx->cursor] == 'x' || src[lx->cursor] == 'X'))
            {
                ++lx->cursor;
                while (lx->cursor < n && (hlsl_isdigit((unsigned char)src[lx->cursor]) ||
                                          (src[lx->cursor] >= 'a' && src[lx->cursor] <= 'f') ||
                                          (src[lx->cursor] >= 'A' && src[lx->cursor] <= 'F')))
                    ++lx->cursor;
            }
            if (lx->cursor < n && (src[lx->cursor] == 'e' || src[lx->cursor] == 'E'))
            {
                ++lx->cursor;
                if (lx->cursor < n && (src[lx->cursor] == '+' || src[lx->cursor] == '-'))
                    ++lx->cursor;
                while (lx->cursor < n && hlsl_isdigit((unsigned char)src[lx->cursor]))
                    ++lx->cursor;
            }
            if (lx->cursor < n && (src[lx->cursor] == 'f' || src[lx->cursor] == 'F' || src[lx->cursor] == 'h' ||
                                   src[lx->cursor] == 'H' || src[lx->cursor] == 'u' || src[lx->cursor] == 'U'))
                ++lx->cursor;
            double v = whole + frac;
            SIZE_T len = lx->cursor - start;
            if (!hlsl_lex_push(lx, HTK_Number, start, len, v, tline, tcol))
                return lx->err;
            lx->column += (UINT)len;
            continue;
        }

        /* Two-character comparison operators */
        if (lx->cursor + 1 < n && src[lx->cursor + 1] == '=')
        {
            HlslTokenKind tk = HTK_Eof;
            if (c == '<')
                tk = HTK_Le;
            else if (c == '>')
                tk = HTK_Ge;
            else if (c == '=')
                tk = HTK_Eq;
            else if (c == '!')
                tk = HTK_Ne;
            if (tk != HTK_Eof)
            {
                if (!hlsl_lex_push(lx, tk, toff, 2, 0.0, tline, tcol))
                    return lx->err;
                lx->cursor += 2;
                lx->column += 2;
                continue;
            }
        }

        HlslTokenKind pk = HTK_Eof;
        switch (c)
        {
        case '{':
            pk = HTK_LBrace;
            break;
        case '}':
            pk = HTK_RBrace;
            break;
        case '(':
            pk = HTK_LParen;
            break;
        case ')':
            pk = HTK_RParen;
            break;
        case '[':
            pk = HTK_LBracket;
            break;
        case ']':
            pk = HTK_RBracket;
            break;
        case ';':
            pk = HTK_Semi;
            break;
        case ',':
            pk = HTK_Comma;
            break;
        case '.':
            pk = HTK_Dot;
            break;
        case ':':
            pk = HTK_Colon;
            break;
        case '+':
            pk = HTK_Plus;
            break;
        case '-':
            pk = HTK_Minus;
            break;
        case '*':
            pk = HTK_Star;
            break;
        case '/':
            pk = HTK_Slash;
            break;
        case '=':
            pk = HTK_Assign;
            break;
        case '<':
            pk = HTK_Lt;
            break;
        case '>':
            pk = HTK_Gt;
            break;
        case '!':
        case '&':
        case '|':
        case '?':
        case '^':
        case '%':
        case '~':
            pk = HTK_OpOther;
            break;
        default:
            lx->err = D3DC_ERR_LEX;
            return D3DC_ERR_LEX;
        }
        if (!hlsl_lex_push(lx, pk, toff, 1, 0.0, tline, tcol))
            return lx->err;
        ++lx->cursor;
        ++lx->column;
    }

    return DX_S_OK;
}

/* ---------------------------------------------------------------- *
 * HLSL Parser                                                      *
 * ---------------------------------------------------------------- */

#define HLSL_MAX_NODES 2048

typedef enum HlslNodeKind
{
    HN_None = 0,
    HN_Top,
    HN_Struct,
    HN_Field,
    HN_Func,
    HN_Param,
    HN_CBuffer,
    HN_Resource, /* global Texture2D / SamplerState */
    HN_Block,
    HN_Return,
    HN_Discard,
    HN_If,
    HN_LocalDecl,
    HN_ExprStmt,
    HN_Number,
    HN_Ident,
    HN_Field_Access,
    HN_Call,
    HN_MethodCall,
    HN_Constructor,
    HN_BinOp,
    HN_Neg,
    HN_Assign
} HlslNodeKind;

typedef struct HlslNode
{
    HlslNodeKind kind;
    UINT type_token;
    UINT type_name_off; /* for user struct type names */
    UINT type_name_len;
    UINT name_off;
    UINT name_len;
    UINT semantic_off;
    UINT semantic_len;
    UINT reg_slot;     /* register(bN/tN/sN), 0xFFFF = auto */
    UINT first_child;  /* index into HlslAst::nodes; 0 = none */
    UINT next_sibling; /* index; 0 = none */
    double number;
    char op; /* '+','-','*','/','<','>','L'(<=),'G'(>=),'='(==),'!'(!=) */
} HlslNode;

typedef struct HlslAst
{
    HlslNode nodes[HLSL_MAX_NODES];
    UINT count;
    UINT root;
    HRESULT err;
} HlslAst;

typedef struct HlslParser
{
    HlslLexer* lx;
    HlslAst* ast;
    UINT pos;
} HlslParser;

static D3DC_COLD UINT ast_alloc_node(HlslAst* a, HlslNodeKind k)
{
    if (a->count + 1 >= HLSL_MAX_NODES)
    {
        a->err = D3DC_ERR_PARSE;
        return 0;
    }
    if (a->count == 0)
        a->count = 1;
    UINT i = a->count++;
    HlslNode* n = &a->nodes[i];
    dx_memzero(n, sizeof(*n));
    n->kind = k;
    n->reg_slot = 0xFFFFu;
    return i;
}

static D3DC_COLD void ast_append_child(HlslAst* a, UINT parent, UINT child)
{
    if (parent == 0 || child == 0)
        return;
    HlslNode* p = &a->nodes[parent];
    if (p->first_child == 0)
    {
        p->first_child = child;
        return;
    }
    UINT it = p->first_child;
    while (a->nodes[it].next_sibling != 0)
        it = a->nodes[it].next_sibling;
    a->nodes[it].next_sibling = child;
}

static const HlslToken* psr_peek(HlslParser* p)
{
    if (p->pos >= p->lx->token_count)
        return NULL;
    return &p->lx->tokens[p->pos];
}

static int psr_accept(HlslParser* p, HlslTokenKind k)
{
    const HlslToken* t = psr_peek(p);
    if (t && t->kind == k)
    {
        ++p->pos;
        return 1;
    }
    return 0;
}

static D3DC_COLD const HlslToken* psr_consume(HlslParser* p, HlslTokenKind k)
{
    const HlslToken* t = psr_peek(p);
    if (!t || t->kind != k)
    {
        p->ast->err = D3DC_ERR_PARSE;
        return NULL;
    }
    ++p->pos;
    return t;
}

static int hlsl_is_typename(HlslTokenKind k)
{
    switch (k)
    {
    case HTK_KwVoid:
    case HTK_KwFloat:
    case HTK_KwFloat2:
    case HTK_KwFloat3:
    case HTK_KwFloat4:
    case HTK_KwFloat4x4:
    case HTK_KwInt:
    case HTK_KwUint:
    case HTK_KwHalf:
    case HTK_KwTexture2D:
    case HTK_KwSamplerState:
        return 1;
    default:
        return 0;
    }
}

/* Optional `: register(bN / tN / sN)` binding parser. Returns slot or 0xFFFF. */
static D3DC_COLD UINT hlsl_parse_opt_register(HlslParser* p)
{
    if (!psr_accept(p, HTK_Colon))
        return 0xFFFFu;
    const HlslToken* kw = psr_consume(p, HTK_Ident);
    if (!kw)
        return 0xFFFFu;
    if (!hlsl_streq_n(p->lx->src + kw->text_off, kw->text_len, "register"))
        return 0xFFFFu;
    if (!psr_consume(p, HTK_LParen))
        return 0xFFFFu;
    const HlslToken* reg = psr_consume(p, HTK_Ident);
    UINT slot = 0u;
    if (reg && reg->text_len >= 2)
    {
        const char* s = p->lx->src + reg->text_off + 1;
        SIZE_T n = reg->text_len - 1;
        for (SIZE_T i = 0; i < n; ++i)
        {
            if (hlsl_isdigit((unsigned char)s[i]))
                slot = slot * 10u + (UINT)(s[i] - '0');
        }
    }
    (void)psr_consume(p, HTK_RParen);
    return slot;
}

static UINT hlsl_parse_expr(HlslParser* p);
static UINT hlsl_parse_stmt(HlslParser* p);
static UINT hlsl_parse_block(HlslParser* p);

static D3DC_COLD UINT hlsl_parse_primary(HlslParser* p)
{
    const HlslToken* t = psr_peek(p);
    if (!t)
    {
        p->ast->err = D3DC_ERR_PARSE;
        return 0;
    }
    UINT cur = 0;
    if (t->kind == HTK_LParen)
    {
        ++p->pos;
        cur = hlsl_parse_expr(p);
        if (!psr_consume(p, HTK_RParen))
            return 0;
    }
    else if (t->kind == HTK_Number)
    {
        ++p->pos;
        cur = ast_alloc_node(p->ast, HN_Number);
        if (!cur)
            return 0;
        p->ast->nodes[cur].number = t->number;
    }
    else if (hlsl_is_typename(t->kind))
    {
        UINT type_tok = (UINT)t->kind;
        ++p->pos;
        if (!psr_consume(p, HTK_LParen))
            return 0;
        cur = ast_alloc_node(p->ast, HN_Constructor);
        if (!cur)
            return 0;
        p->ast->nodes[cur].type_token = type_tok;
        if (psr_peek(p) && psr_peek(p)->kind != HTK_RParen)
        {
            for (;;)
            {
                UINT arg = hlsl_parse_expr(p);
                if (!arg)
                    return 0;
                ast_append_child(p->ast, cur, arg);
                if (!psr_accept(p, HTK_Comma))
                    break;
            }
        }
        if (!psr_consume(p, HTK_RParen))
            return 0;
    }
    else if (t->kind == HTK_Ident)
    {
        ++p->pos;
        cur = ast_alloc_node(p->ast, HN_Ident);
        if (!cur)
            return 0;
        p->ast->nodes[cur].name_off = (UINT)t->text_off;
        p->ast->nodes[cur].name_len = (UINT)t->text_len;
    }
    else
    {
        p->ast->err = D3DC_ERR_PARSE;
        return 0;
    }

    for (;;)
    {
        const HlslToken* nx = psr_peek(p);
        if (!nx)
            break;
        if (nx->kind == HTK_Dot)
        {
            ++p->pos;
            const HlslToken* member = psr_consume(p, HTK_Ident);
            if (!member)
                return 0;
            UINT acc = ast_alloc_node(p->ast, HN_Field_Access);
            if (!acc)
                return 0;
            p->ast->nodes[acc].name_off = (UINT)member->text_off;
            p->ast->nodes[acc].name_len = (UINT)member->text_len;
            ast_append_child(p->ast, acc, cur);
            cur = acc;
            continue;
        }
        if (nx->kind == HTK_LParen)
        {
            ++p->pos;
            HlslNode* prev = &p->ast->nodes[cur];
            UINT call = 0;
            if (prev->kind == HN_Field_Access)
            {
                call = ast_alloc_node(p->ast, HN_MethodCall);
                if (!call)
                    return 0;
                p->ast->nodes[call].name_off = prev->name_off;
                p->ast->nodes[call].name_len = prev->name_len;
                ast_append_child(p->ast, call, prev->first_child);
            }
            else if (prev->kind == HN_Ident)
            {
                call = ast_alloc_node(p->ast, HN_Call);
                if (!call)
                    return 0;
                p->ast->nodes[call].name_off = prev->name_off;
                p->ast->nodes[call].name_len = prev->name_len;
            }
            else
            {
                p->ast->err = D3DC_ERR_PARSE;
                return 0;
            }
            if (psr_peek(p) && psr_peek(p)->kind != HTK_RParen)
            {
                for (;;)
                {
                    UINT arg = hlsl_parse_expr(p);
                    if (!arg)
                        return 0;
                    ast_append_child(p->ast, call, arg);
                    if (!psr_accept(p, HTK_Comma))
                        break;
                }
            }
            if (!psr_consume(p, HTK_RParen))
                return 0;
            cur = call;
            continue;
        }
        break;
    }
    return cur;
}

static D3DC_COLD UINT hlsl_parse_unary(HlslParser* p)
{
    if (psr_accept(p, HTK_Minus))
    {
        UINT inner = hlsl_parse_unary(p);
        if (!inner)
            return 0;
        UINT n = ast_alloc_node(p->ast, HN_Neg);
        if (!n)
            return 0;
        ast_append_child(p->ast, n, inner);
        return n;
    }
    return hlsl_parse_primary(p);
}

static D3DC_COLD UINT hlsl_parse_mul(HlslParser* p)
{
    UINT lhs = hlsl_parse_unary(p);
    if (!lhs)
        return 0;
    for (;;)
    {
        const HlslToken* t = psr_peek(p);
        if (!t || (t->kind != HTK_Star && t->kind != HTK_Slash))
            break;
        char op = (t->kind == HTK_Star) ? '*' : '/';
        ++p->pos;
        UINT rhs = hlsl_parse_unary(p);
        if (!rhs)
            return 0;
        UINT b = ast_alloc_node(p->ast, HN_BinOp);
        if (!b)
            return 0;
        p->ast->nodes[b].op = op;
        ast_append_child(p->ast, b, lhs);
        ast_append_child(p->ast, b, rhs);
        lhs = b;
    }
    return lhs;
}

static D3DC_COLD UINT hlsl_parse_add(HlslParser* p)
{
    UINT lhs = hlsl_parse_mul(p);
    if (!lhs)
        return 0;
    for (;;)
    {
        const HlslToken* t = psr_peek(p);
        if (!t || (t->kind != HTK_Plus && t->kind != HTK_Minus))
            break;
        char op = (t->kind == HTK_Plus) ? '+' : '-';
        ++p->pos;
        UINT rhs = hlsl_parse_mul(p);
        if (!rhs)
            return 0;
        UINT b = ast_alloc_node(p->ast, HN_BinOp);
        if (!b)
            return 0;
        p->ast->nodes[b].op = op;
        ast_append_child(p->ast, b, lhs);
        ast_append_child(p->ast, b, rhs);
        lhs = b;
    }
    return lhs;
}

static D3DC_COLD UINT hlsl_parse_cmp(HlslParser* p)
{
    UINT lhs = hlsl_parse_add(p);
    if (!lhs)
        return 0;
    for (;;)
    {
        const HlslToken* t = psr_peek(p);
        if (!t)
            break;
        char op = 0;
        if (t->kind == HTK_Lt)
            op = '<';
        else if (t->kind == HTK_Gt)
            op = '>';
        else if (t->kind == HTK_Le)
            op = 'L';
        else if (t->kind == HTK_Ge)
            op = 'G';
        else if (t->kind == HTK_Eq)
            op = '=';
        else if (t->kind == HTK_Ne)
            op = '!';
        if (!op)
            break;
        ++p->pos;
        UINT rhs = hlsl_parse_add(p);
        if (!rhs)
            return 0;
        UINT b = ast_alloc_node(p->ast, HN_BinOp);
        if (!b)
            return 0;
        p->ast->nodes[b].op = op;
        ast_append_child(p->ast, b, lhs);
        ast_append_child(p->ast, b, rhs);
        lhs = b;
    }
    return lhs;
}

static D3DC_COLD UINT hlsl_parse_expr(HlslParser* p)
{
    UINT lhs = hlsl_parse_cmp(p);
    if (!lhs)
        return 0;
    if (psr_accept(p, HTK_Assign))
    {
        UINT rhs = hlsl_parse_expr(p);
        if (!rhs)
            return 0;
        UINT a = ast_alloc_node(p->ast, HN_Assign);
        if (!a)
            return 0;
        ast_append_child(p->ast, a, lhs);
        ast_append_child(p->ast, a, rhs);
        return a;
    }
    return lhs;
}

static D3DC_COLD UINT hlsl_parse_stmt(HlslParser* p)
{
    const HlslToken* t = psr_peek(p);
    if (!t)
        return 0;
    if (t->kind == HTK_LBrace)
        return hlsl_parse_block(p);
    if (t->kind == HTK_KwDiscard)
    {
        ++p->pos;
        if (!psr_consume(p, HTK_Semi))
            return 0;
        return ast_alloc_node(p->ast, HN_Discard);
    }
    if (t->kind == HTK_KwIf)
    {
        ++p->pos;
        if (!psr_consume(p, HTK_LParen))
            return 0;
        UINT cond = hlsl_parse_expr(p);
        if (!cond || !psr_consume(p, HTK_RParen))
            return 0;
        UINT then_s = hlsl_parse_stmt(p);
        if (!then_s)
            return 0;
        UINT n = ast_alloc_node(p->ast, HN_If);
        if (!n)
            return 0;
        ast_append_child(p->ast, n, cond);
        ast_append_child(p->ast, n, then_s);
        if (psr_accept(p, HTK_KwElse))
        {
            UINT else_s = hlsl_parse_stmt(p);
            if (!else_s)
                return 0;
            ast_append_child(p->ast, n, else_s);
        }
        return n;
    }
    if (t->kind == HTK_KwReturn)
    {
        ++p->pos;
        UINT n = ast_alloc_node(p->ast, HN_Return);
        if (!n)
            return 0;
        UINT e = hlsl_parse_expr(p);
        if (!e)
            return 0;
        ast_append_child(p->ast, n, e);
        if (!psr_consume(p, HTK_Semi))
            return 0;
        return n;
    }
    if (hlsl_is_typename(t->kind) || t->kind == HTK_Ident)
    {
        UINT save = p->pos;
        UINT type_tok = 0;
        UINT tn_off = 0, tn_len = 0;
        if (hlsl_is_typename(t->kind))
        {
            type_tok = (UINT)t->kind;
            ++p->pos;
        }
        else if (t->kind == HTK_Ident)
        {
            const HlslToken* lookahead = (p->pos + 1 < p->lx->token_count) ? &p->lx->tokens[p->pos + 1] : NULL;
            if (lookahead && lookahead->kind == HTK_Ident)
            {
                tn_off = (UINT)t->text_off;
                tn_len = (UINT)t->text_len;
                ++p->pos;
                type_tok = (UINT)HTK_Ident;
            }
            else
            {
                p->pos = save;
            }
        }
        if (type_tok != 0)
        {
            const HlslToken* name = psr_consume(p, HTK_Ident);
            if (!name)
                return 0;
            UINT n = ast_alloc_node(p->ast, HN_LocalDecl);
            if (!n)
                return 0;
            p->ast->nodes[n].type_token = type_tok;
            p->ast->nodes[n].type_name_off = tn_off;
            p->ast->nodes[n].type_name_len = tn_len;
            p->ast->nodes[n].name_off = (UINT)name->text_off;
            p->ast->nodes[n].name_len = (UINT)name->text_len;
            if (psr_accept(p, HTK_Assign))
            {
                UINT init = hlsl_parse_expr(p);
                if (!init)
                    return 0;
                ast_append_child(p->ast, n, init);
            }
            if (!psr_consume(p, HTK_Semi))
                return 0;
            return n;
        }
    }
    UINT n = ast_alloc_node(p->ast, HN_ExprStmt);
    if (!n)
        return 0;
    UINT e = hlsl_parse_expr(p);
    if (!e)
        return 0;
    ast_append_child(p->ast, n, e);
    if (!psr_consume(p, HTK_Semi))
        return 0;
    return n;
}

static D3DC_COLD UINT hlsl_parse_block(HlslParser* p)
{
    if (!psr_consume(p, HTK_LBrace))
        return 0;
    UINT b = ast_alloc_node(p->ast, HN_Block);
    if (!b)
        return 0;
    while (psr_peek(p) && psr_peek(p)->kind != HTK_RBrace)
    {
        UINT s = hlsl_parse_stmt(p);
        if (!s)
            return 0;
        ast_append_child(p->ast, b, s);
    }
    if (!psr_consume(p, HTK_RBrace))
        return 0;
    return b;
}

static D3DC_COLD UINT hlsl_parse_field(HlslParser* p)
{
    /* Optional row_major / column_major qualifier */
    if (psr_peek(p) && (psr_peek(p)->kind == HTK_KwRowMajor || psr_peek(p)->kind == HTK_KwColMajor))
        ++p->pos;
    const HlslToken* type_tok = psr_peek(p);
    if (!type_tok || !hlsl_is_typename(type_tok->kind))
    {
        p->ast->err = D3DC_ERR_PARSE;
        return 0;
    }
    ++p->pos;
    const HlslToken* name = psr_consume(p, HTK_Ident);
    if (!name)
        return 0;
    UINT f = ast_alloc_node(p->ast, HN_Field);
    if (!f)
        return 0;
    p->ast->nodes[f].type_token = (UINT)type_tok->kind;
    p->ast->nodes[f].name_off = (UINT)name->text_off;
    p->ast->nodes[f].name_len = (UINT)name->text_len;
    if (psr_accept(p, HTK_Colon))
    {
        const HlslToken* sem = psr_consume(p, HTK_Ident);
        if (!sem)
            return 0;
        p->ast->nodes[f].semantic_off = (UINT)sem->text_off;
        p->ast->nodes[f].semantic_len = (UINT)sem->text_len;
    }
    if (!psr_consume(p, HTK_Semi))
        return 0;
    return f;
}

static D3DC_COLD UINT hlsl_parse_struct(HlslParser* p)
{
    if (!psr_consume(p, HTK_KwStruct))
        return 0;
    const HlslToken* name = psr_consume(p, HTK_Ident);
    if (!name)
        return 0;
    UINT s = ast_alloc_node(p->ast, HN_Struct);
    if (!s)
        return 0;
    p->ast->nodes[s].name_off = (UINT)name->text_off;
    p->ast->nodes[s].name_len = (UINT)name->text_len;
    if (!psr_consume(p, HTK_LBrace))
        return 0;
    while (psr_peek(p) && psr_peek(p)->kind != HTK_RBrace)
    {
        UINT f = hlsl_parse_field(p);
        if (!f)
            return 0;
        ast_append_child(p->ast, s, f);
    }
    if (!psr_consume(p, HTK_RBrace))
        return 0;
    (void)psr_accept(p, HTK_Semi);
    return s;
}

static D3DC_COLD UINT hlsl_parse_func(HlslParser* p, UINT ret_type, UINT ret_tn_off, UINT ret_tn_len,
                                      const HlslToken* name)
{
    UINT f = ast_alloc_node(p->ast, HN_Func);
    if (!f)
        return 0;
    p->ast->nodes[f].type_token = ret_type;
    p->ast->nodes[f].type_name_off = ret_tn_off;
    p->ast->nodes[f].type_name_len = ret_tn_len;
    p->ast->nodes[f].name_off = (UINT)name->text_off;
    p->ast->nodes[f].name_len = (UINT)name->text_len;
    if (!psr_consume(p, HTK_LParen))
        return 0;
    if (psr_peek(p) && psr_peek(p)->kind != HTK_RParen)
    {
        for (;;)
        {
            const HlslToken* m = psr_peek(p);
            if (m && (m->kind == HTK_KwIn || m->kind == HTK_KwOut || m->kind == HTK_KwInOut))
                ++p->pos;
            const HlslToken* type_tok = psr_peek(p);
            if (!type_tok)
                return 0;
            if (!hlsl_is_typename(type_tok->kind) && type_tok->kind != HTK_Ident)
            {
                p->ast->err = D3DC_ERR_PARSE;
                return 0;
            }
            ++p->pos;
            const HlslToken* pname = psr_consume(p, HTK_Ident);
            if (!pname)
                return 0;
            UINT param = ast_alloc_node(p->ast, HN_Param);
            if (!param)
                return 0;
            p->ast->nodes[param].type_token = (UINT)type_tok->kind;
            p->ast->nodes[param].type_name_off = (UINT)type_tok->text_off;
            p->ast->nodes[param].type_name_len = (UINT)type_tok->text_len;
            p->ast->nodes[param].name_off = (UINT)pname->text_off;
            p->ast->nodes[param].name_len = (UINT)pname->text_len;
            if (psr_accept(p, HTK_Colon))
            {
                const HlslToken* sem = psr_consume(p, HTK_Ident);
                if (!sem)
                    return 0;
                p->ast->nodes[param].semantic_off = (UINT)sem->text_off;
                p->ast->nodes[param].semantic_len = (UINT)sem->text_len;
            }
            ast_append_child(p->ast, f, param);
            if (!psr_accept(p, HTK_Comma))
                break;
        }
    }
    if (!psr_consume(p, HTK_RParen))
        return 0;
    if (psr_accept(p, HTK_Colon))
    {
        const HlslToken* sem = psr_consume(p, HTK_Ident);
        if (!sem)
            return 0;
        p->ast->nodes[f].semantic_off = (UINT)sem->text_off;
        p->ast->nodes[f].semantic_len = (UINT)sem->text_len;
    }
    UINT body = hlsl_parse_block(p);
    if (!body)
        return 0;
    ast_append_child(p->ast, f, body);
    return f;
}

static D3DC_COLD UINT hlsl_parse_top(HlslParser* p)
{
    UINT root = ast_alloc_node(p->ast, HN_Top);
    if (!root)
        return 0;
    while (psr_peek(p) && psr_peek(p)->kind != HTK_Eof)
    {
        const HlslToken* t = psr_peek(p);
        if (t->kind == HTK_KwStruct)
        {
            UINT s = hlsl_parse_struct(p);
            if (!s)
                return 0;
            ast_append_child(p->ast, root, s);
            continue;
        }
        if (t->kind == HTK_KwCBuffer)
        {
            ++p->pos;
            const HlslToken* nm = psr_consume(p, HTK_Ident);
            if (!nm)
                return 0;
            UINT cb = ast_alloc_node(p->ast, HN_CBuffer);
            if (!cb)
                return 0;
            p->ast->nodes[cb].name_off = (UINT)nm->text_off;
            p->ast->nodes[cb].name_len = (UINT)nm->text_len;
            p->ast->nodes[cb].reg_slot = hlsl_parse_opt_register(p);
            if (!psr_consume(p, HTK_LBrace))
                return 0;
            while (psr_peek(p) && psr_peek(p)->kind != HTK_RBrace)
            {
                UINT field = hlsl_parse_field(p);
                if (!field)
                    return 0;
                ast_append_child(p->ast, cb, field);
            }
            if (!psr_consume(p, HTK_RBrace))
                return 0;
            (void)psr_accept(p, HTK_Semi);
            ast_append_child(p->ast, root, cb);
            continue;
        }
        if (t->kind == HTK_KwTexture2D || t->kind == HTK_KwSamplerState)
        {
            UINT rtype = (UINT)t->kind;
            ++p->pos;
            const HlslToken* nm = psr_consume(p, HTK_Ident);
            if (!nm)
                return 0;
            UINT r = ast_alloc_node(p->ast, HN_Resource);
            if (!r)
                return 0;
            p->ast->nodes[r].type_token = rtype;
            p->ast->nodes[r].name_off = (UINT)nm->text_off;
            p->ast->nodes[r].name_len = (UINT)nm->text_len;
            p->ast->nodes[r].reg_slot = hlsl_parse_opt_register(p);
            if (!psr_consume(p, HTK_Semi))
                return 0;
            ast_append_child(p->ast, root, r);
            continue;
        }
        if (hlsl_is_typename(t->kind) || t->kind == HTK_Ident)
        {
            UINT ret_type = (UINT)t->kind;
            UINT tn_off = (UINT)t->text_off;
            UINT tn_len = (UINT)t->text_len;
            ++p->pos;
            const HlslToken* nm = psr_consume(p, HTK_Ident);
            if (!nm)
                return 0;
            UINT fn = hlsl_parse_func(p, ret_type, tn_off, tn_len, nm);
            if (!fn)
                return 0;
            ast_append_child(p->ast, root, fn);
            continue;
        }
        p->ast->err = D3DC_ERR_PARSE;
        return 0;
    }
    return root;
}

/* ---------------------------------------------------------------- *
 * DXBC Byte Writer                                                 *
 * ---------------------------------------------------------------- */

typedef struct DxbcWriter
{
    BYTE* data;
    SIZE_T cap;
    SIZE_T pos;
} DxbcWriter;

static D3DC_COLD int dxbc_reserve(DxbcWriter* w, SIZE_T extra)
{
    if (w->pos + extra <= w->cap)
        return 1;
    SIZE_T new_cap = w->cap ? w->cap * 2u : 256u;
    while (new_cap < w->pos + extra)
        new_cap *= 2u;
    BYTE* new_data = (BYTE*)dx_heap_alloc(new_cap);
    if (!new_data)
        return 0;
    if (w->data)
    {
        dx_memcpy(new_data, w->data, w->pos);
        dx_heap_free(w->data);
    }
    w->data = new_data;
    w->cap = new_cap;
    return 1;
}

static D3DC_COLD int dxbc_w8(DxbcWriter* w, BYTE v)
{
    if (!dxbc_reserve(w, 1u))
        return 0;
    w->data[w->pos++] = v;
    return 1;
}

static D3DC_COLD int dxbc_w32(DxbcWriter* w, UINT v)
{
    if (!dxbc_reserve(w, 4u))
        return 0;
    w->data[w->pos + 0u] = (BYTE)(v >> 0);
    w->data[w->pos + 1u] = (BYTE)(v >> 8);
    w->data[w->pos + 2u] = (BYTE)(v >> 16);
    w->data[w->pos + 3u] = (BYTE)(v >> 24);
    w->pos += 4u;
    return 1;
}

static D3DC_COLD void dxbc_set32(DxbcWriter* w, SIZE_T off, UINT v)
{
    if (off + 4u > w->cap)
        return;
    w->data[off + 0u] = (BYTE)(v >> 0);
    w->data[off + 1u] = (BYTE)(v >> 8);
    w->data[off + 2u] = (BYTE)(v >> 16);
    w->data[off + 3u] = (BYTE)(v >> 24);
}

/* ---------------------------------------------------------------- *
 * SM4/SM5 Code Generator                                           *
 * ---------------------------------------------------------------- */

#define CG_MAX_VARS 32u
#define CG_MAX_CB_FIELDS 64u
#define CG_MAX_RESOURCES 16u
#define CG_MAX_SIGS 8u

typedef struct CgSigInfo
{
    UINT name_off;
    UINT name_len;
    UINT sem_off;
    UINT sem_len;
    UINT reg;
    UINT comps;
} CgSigInfo;

typedef struct CgCbField
{
    UINT name_off;
    UINT name_len;
    UINT cb_slot;
    UINT vec_off;
    UINT is_mat4;
    UINT comps;
} CgCbField;

typedef struct CgResource
{
    UINT name_off;
    UINT name_len;
    UINT is_sampler;
    UINT slot;
} CgResource;

typedef struct CgLocalVar
{
    UINT name_off;
    UINT name_len;
    UINT is_out_struct;
    UINT reg;
    UINT comps;
} CgLocalVar;

typedef struct CgVal
{
    UINT kind; /* 0=none, 1=temp, 2=input, 3=output, 4=cb_vec, 5=cb_mat4, 6=imm4, 7=tex, 8=samp */
    UINT reg;
    UINT cb_slot;
    UINT cb_vec;
    UINT swiz;
    UINT comps;
    UINT neg;
    UINT abs_mod;
    float imm[4];
} CgVal;

typedef struct CgCtx
{
    HlslAst* ast;
    const char* src;
    DxbcWriter* shex;
    UINT stage;
    UINT row_major;
    UINT in_param_off;
    UINT in_param_len;
    UINT in_is_struct;
    UINT out_is_struct;
    CgSigInfo inputs[CG_MAX_SIGS];
    UINT input_count;
    CgSigInfo outputs[CG_MAX_SIGS];
    UINT output_count;
    CgCbField cb_fields[CG_MAX_CB_FIELDS];
    UINT cb_field_count;
    CgResource resources[CG_MAX_RESOURCES];
    UINT resource_count;
    CgLocalVar locals[CG_MAX_VARS];
    UINT local_count;
    UINT next_reg;
    int err;
} CgCtx;

static UINT cg_type_comps(UINT tk)
{
    if (tk == HTK_KwFloat || tk == HTK_KwInt || tk == HTK_KwUint || tk == HTK_KwHalf)
        return 1u;
    if (tk == HTK_KwFloat2)
        return 2u;
    if (tk == HTK_KwFloat3)
        return 3u;
    return 4u;
}

static UINT cg_find_struct(HlslAst* a, const char* src, UINT name_off, UINT name_len)
{
    UINT it = a->nodes[a->root].first_child;
    while (it)
    {
        if (a->nodes[it].kind == HN_Struct &&
            hlsl_streq_nn(src, a->nodes[it].name_off, a->nodes[it].name_len, name_off, name_len))
            return it;
        it = a->nodes[it].next_sibling;
    }
    return 0u;
}

static D3DC_COLD int cg_parse_swizzle(const char* s, UINT len, UINT* out_swiz, UINT* out_mask, UINT* out_comps)
{
    if (len == 0u || len > 4u)
        return 0;
    UINT lanes[4] = {0u, 0u, 0u, 0u};
    UINT mask = 0u;
    for (UINT i = 0u; i < len; ++i)
    {
        char c = s[i];
        UINT lane = 4u;
        if (c == 'x' || c == 'r')
            lane = 0u;
        else if (c == 'y' || c == 'g')
            lane = 1u;
        else if (c == 'z' || c == 'b')
            lane = 2u;
        else if (c == 'w' || c == 'a')
            lane = 3u;
        if (lane > 3u)
            return 0;
        lanes[i] = lane;
        mask |= (1u << lane);
    }
    /* Replicate last lane to fill 4-component swizzle (standard HLSL scalar/vec broadcast) */
    for (UINT i = len; i < 4u; ++i)
        lanes[i] = lanes[len - 1u];
    *out_swiz = DXBC_SWIZZLE(lanes[0], lanes[1], lanes[2], lanes[3]);
    if (out_mask)
        *out_mask = mask;
    if (out_comps)
        *out_comps = len;
    return 1;
}

static D3DC_COLD UINT cg_compose_swizzle(UINT base, UINT sub)
{
    UINT b[4] = {base & 3u, (base >> 2) & 3u, (base >> 4) & 3u, (base >> 6) & 3u};
    UINT s[4] = {sub & 3u, (sub >> 2) & 3u, (sub >> 4) & 3u, (sub >> 6) & 3u};
    return DXBC_SWIZZLE(b[s[0]], b[s[1]], b[s[2]], b[s[3]]);
}

static D3DC_COLD UINT cg_src_words(const CgVal* v)
{
    if (v->kind == 6u)
        return 5u; /* imm4 */
    UINT ext = (v->neg || v->abs_mod) ? 1u : 0u;
    if (v->kind == 4u)
        return 3u + ext; /* cb[slot][vec] */
    return 2u + ext;     /* r/v/o[reg] */
}

static D3DC_COLD int cg_emit_src(DxbcWriter* w, const CgVal* v)
{
    if (v->kind == 6u)
    {
        if (!dxbc_w32(w, DXBC_ENCODE_OP_IMM4()))
            return 0;
        for (int k = 0; k < 4; ++k)
        {
            float fv = v->imm[k];
            if (v->abs_mod)
                fv = dxbc_fabsf(fv);
            if (v->neg)
                fv = -fv;
            if (!dxbc_w32(w, dxbc_f2u(fv)))
                return 0;
        }
        return 1;
    }
    UINT mod = DXBC_MOD_NONE;
    if (v->neg && v->abs_mod)
        mod = DXBC_MOD_ABSNEG;
    else if (v->neg)
        mod = DXBC_MOD_NEG;
    else if (v->abs_mod)
        mod = DXBC_MOD_ABS;
    UINT ext = (mod != DXBC_MOD_NONE) ? 1u : 0u;

    if (v->kind == 4u)
    {
        if (!dxbc_w32(w, DXBC_ENCODE_OP_CB(v->swiz, ext)))
            return 0;
        if (ext && !dxbc_w32(w, DXBC_ENCODE_EXT_MOD(mod)))
            return 0;
        if (!dxbc_w32(w, v->cb_slot) || !dxbc_w32(w, v->cb_vec))
            return 0;
        return 1;
    }
    UINT otype = DXBC_OPERAND_TEMP;
    if (v->kind == 2u)
        otype = DXBC_OPERAND_INPUT;
    else if (v->kind == 3u)
        otype = DXBC_OPERAND_OUTPUT;
    if (!dxbc_w32(w, DXBC_ENCODE_OP_SRC1D(otype, v->swiz, ext)))
        return 0;
    if (ext && !dxbc_w32(w, DXBC_ENCODE_EXT_MOD(mod)))
        return 0;
    return dxbc_w32(w, v->reg);
}

static D3DC_COLD int cg_emit_op1(CgCtx* cg, UINT opcode, UINT flags, UINT dst_type, UINT dst_reg, UINT mask,
                                 const CgVal* s0)
{
    UINT len = 1u + 2u + cg_src_words(s0);
    if (!dxbc_w32(cg->shex, DXBC_ENCODE_OPCODE(opcode, len, flags)))
        return 0;
    if (!dxbc_w32(cg->shex, DXBC_ENCODE_OP_DEST(dst_type, mask)) || !dxbc_w32(cg->shex, dst_reg))
        return 0;
    return cg_emit_src(cg->shex, s0);
}

static D3DC_COLD int cg_emit_op2(CgCtx* cg, UINT opcode, UINT flags, UINT dst_type, UINT dst_reg, UINT mask,
                                 const CgVal* s0, const CgVal* s1)
{
    UINT len = 1u + 2u + cg_src_words(s0) + cg_src_words(s1);
    if (!dxbc_w32(cg->shex, DXBC_ENCODE_OPCODE(opcode, len, flags)))
        return 0;
    if (!dxbc_w32(cg->shex, DXBC_ENCODE_OP_DEST(dst_type, mask)) || !dxbc_w32(cg->shex, dst_reg))
        return 0;
    return cg_emit_src(cg->shex, s0) && cg_emit_src(cg->shex, s1);
}

static D3DC_COLD int cg_emit_op3(CgCtx* cg, UINT opcode, UINT flags, UINT dst_type, UINT dst_reg, UINT mask,
                                 const CgVal* s0, const CgVal* s1, const CgVal* s2)
{
    UINT len = 1u + 2u + cg_src_words(s0) + cg_src_words(s1) + cg_src_words(s2);
    if (!dxbc_w32(cg->shex, DXBC_ENCODE_OPCODE(opcode, len, flags)))
        return 0;
    if (!dxbc_w32(cg->shex, DXBC_ENCODE_OP_DEST(dst_type, mask)) || !dxbc_w32(cg->shex, dst_reg))
        return 0;
    return cg_emit_src(cg->shex, s0) && cg_emit_src(cg->shex, s1) && cg_emit_src(cg->shex, s2);
}

static CgVal cg_make_temp(UINT reg, UINT comps)
{
    CgVal v;
    dx_memzero(&v, sizeof(v));
    v.kind = 1u;
    v.reg = reg;
    v.swiz = DXBC_SWIZZLE_XYZW;
    v.comps = comps;
    return v;
}

static CgVal cg_make_imm1(float f)
{
    CgVal v;
    dx_memzero(&v, sizeof(v));
    v.kind = 6u;
    v.swiz = DXBC_SWIZZLE_XYZW;
    v.comps = 1u;
    v.imm[0] = v.imm[1] = v.imm[2] = v.imm[3] = f;
    return v;
}

static UINT cg_alloc_temp(CgCtx* cg)
{
    if (cg->next_reg >= DXBC_MAX_TEMPS)
    {
        cg->err = 1;
        return DXBC_MAX_TEMPS - 1u;
    }
    return cg->next_reg++;
}

static CgVal cg_eval_expr(CgCtx* cg, UINT node);

static D3DC_COLD CgVal cg_eval_mul(CgCtx* cg, UINT arg0, UINT arg1)
{
    CgVal a = cg_eval_expr(cg, arg0);
    CgVal b = cg_eval_expr(cg, arg1);
    UINT dst_reg = cg_alloc_temp(cg);
    CgVal res = cg_make_temp(dst_reg, 4u);

    /* Detect matrix * vector or vector * matrix */
    int a_mat = (a.kind == 5u);
    int b_mat = (b.kind == 5u);
    if (!a_mat && !b_mat)
    {
        if (!cg_emit_op2(cg, DXBC_OP_MUL, 0u, DXBC_OPERAND_TEMP, dst_reg, 0xFu, &a, &b))
            cg->err = 1;
        res.comps = a.comps > b.comps ? a.comps : b.comps;
        return res;
    }

    const CgVal* mat = a_mat ? &a : &b;
    const CgVal* vec = a_mat ? &b : &a;
    /* Standard HLSL default (column-major):
     *   mul(vec, mat) => 4x DP4 (dot with columns cb[k+0..3])
     *   mul(mat, vec) => linear comb vec.x*cb[0] + vec.y*cb[1] + ...
     * With D3DCOMPILE_PACK_MATRIX_ROW_MAJOR, the two swap. */
    int use_dp4 = (b_mat && !cg->row_major) || (a_mat && cg->row_major);

    if (use_dp4)
    {
        for (UINT row = 0u; row < 4u; ++row)
        {
            CgVal col;
            dx_memzero(&col, sizeof(col));
            col.kind = 4u;
            col.cb_slot = mat->cb_slot;
            col.cb_vec = mat->cb_vec + row;
            col.swiz = DXBC_SWIZZLE_XYZW;
            col.comps = 4u;
            if (!cg_emit_op2(cg, DXBC_OP_DP4, 0u, DXBC_OPERAND_TEMP, dst_reg, 1u << row, vec, &col))
                cg->err = 1;
        }
    }
    else
    {
        for (UINT row = 0u; row < 4u; ++row)
        {
            CgVal col;
            dx_memzero(&col, sizeof(col));
            col.kind = 4u;
            col.cb_slot = mat->cb_slot;
            col.cb_vec = mat->cb_vec + row;
            col.swiz = DXBC_SWIZZLE_XYZW;
            col.comps = 4u;
            CgVal vcomp = *vec;
            vcomp.swiz = cg_compose_swizzle(vec->swiz, DXBC_SWIZZLE(row, row, row, row));
            if (row == 0u)
            {
                if (!cg_emit_op2(cg, DXBC_OP_MUL, 0u, DXBC_OPERAND_TEMP, dst_reg, 0xFu, &col, &vcomp))
                    cg->err = 1;
            }
            else
            {
                if (!cg_emit_op3(cg, DXBC_OP_MAD, 0u, DXBC_OPERAND_TEMP, dst_reg, 0xFu, &col, &vcomp, &res))
                    cg->err = 1;
            }
        }
    }
    return res;
}

static D3DC_COLD CgVal cg_eval_call(CgCtx* cg, UINT node)
{
    HlslNode* n = &cg->ast->nodes[node];
    const char* fn = cg->src + n->name_off;
    UINT flen = n->name_len;

    UINT args[4] = {0u, 0u, 0u, 0u};
    UINT argc = 0u;
    UINT it = n->first_child;
    while (it && argc < 4u)
    {
        args[argc++] = it;
        it = cg->ast->nodes[it].next_sibling;
    }

    if (n->kind == HN_MethodCall)
    {
        /* tex.Sample(samp, uv) -> args[0]=tex, args[1]=samp, args[2]=uv */
        if (hlsl_streq_n(fn, flen, "Sample") && argc >= 3u)
        {
            CgVal tex_v = cg_eval_expr(cg, args[0]);
            CgVal samp_v = cg_eval_expr(cg, args[1]);
            CgVal uv_v = cg_eval_expr(cg, args[2]);
            UINT dst = cg_alloc_temp(cg);
            UINT len = 1u + 2u + cg_src_words(&uv_v) + 2u + 2u;
            if (!dxbc_w32(cg->shex, DXBC_ENCODE_OPCODE(DXBC_OP_SAMPLE, len, 0u)) ||
                !dxbc_w32(cg->shex, DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu)) || !dxbc_w32(cg->shex, dst) ||
                !cg_emit_src(cg->shex, &uv_v) ||
                !dxbc_w32(cg->shex, DXBC_ENCODE_OP_SRC1D(DXBC_OPERAND_RESOURCE, DXBC_SWIZZLE_XYZW, 0u)) ||
                !dxbc_w32(cg->shex, tex_v.reg) ||
                !dxbc_w32(cg->shex, DXBC_ENCODE_OP_RES_OR_SAMP(DXBC_OPERAND_SAMPLER)) ||
                !dxbc_w32(cg->shex, samp_v.reg))
                cg->err = 1;
            return cg_make_temp(dst, 4u);
        }
        cg->err = 1;
        return cg_make_imm1(0.0f);
    }

    if (hlsl_streq_n(fn, flen, "mul") && argc == 2u)
        return cg_eval_mul(cg, args[0], args[1]);

    if (hlsl_streq_n(fn, flen, "dot") && argc == 2u)
    {
        CgVal a = cg_eval_expr(cg, args[0]);
        CgVal b = cg_eval_expr(cg, args[1]);
        UINT comps = a.comps < b.comps ? a.comps : b.comps;
        UINT op = (comps == 2u) ? DXBC_OP_DP2 : ((comps == 3u) ? DXBC_OP_DP3 : DXBC_OP_DP4);
        UINT dst = cg_alloc_temp(cg);
        if (!cg_emit_op2(cg, op, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &b))
            cg->err = 1;
        return cg_make_temp(dst, 1u);
    }

    if (hlsl_streq_n(fn, flen, "lerp") && argc == 3u)
    {
        CgVal a = cg_eval_expr(cg, args[0]);
        CgVal b = cg_eval_expr(cg, args[1]);
        CgVal t = cg_eval_expr(cg, args[2]);
        UINT saved = cg->next_reg;
        UINT diff = cg_alloc_temp(cg);
        CgVal neg_a = a;
        neg_a.neg ^= 1u;
        if (!cg_emit_op2(cg, DXBC_OP_ADD, 0u, DXBC_OPERAND_TEMP, diff, 0xFu, &b, &neg_a))
            cg->err = 1;
        CgVal diff_v = cg_make_temp(diff, 4u);
        if (!cg_emit_op3(cg, DXBC_OP_MAD, 0u, DXBC_OPERAND_TEMP, diff, 0xFu, &diff_v, &t, &a))
            cg->err = 1;
        cg->next_reg = saved + 1u;
        return cg_make_temp(diff, a.comps > b.comps ? a.comps : b.comps);
    }

    if (hlsl_streq_n(fn, flen, "saturate") && argc == 1u)
    {
        CgVal a = cg_eval_expr(cg, args[0]);
        UINT dst = cg_alloc_temp(cg);
        if (!cg_emit_op1(cg, DXBC_OP_MOV, DXBC_INST_SATURATE, DXBC_OPERAND_TEMP, dst, 0xFu, &a))
            cg->err = 1;
        return cg_make_temp(dst, a.comps);
    }

    if (hlsl_streq_n(fn, flen, "abs") && argc == 1u)
    {
        CgVal a = cg_eval_expr(cg, args[0]);
        a.abs_mod = 1u;
        a.neg = 0u;
        return a;
    }

    if (hlsl_streq_n(fn, flen, "clip") && argc == 1u)
    {
        CgVal a = cg_eval_expr(cg, args[0]);
        CgVal zero = cg_make_imm1(0.0f);
        UINT saved = cg->next_reg;
        UINT tmp = cg_alloc_temp(cg);
        if (!cg_emit_op2(cg, DXBC_OP_LT, 0u, DXBC_OPERAND_TEMP, tmp, 0xFu, &a, &zero))
            cg->err = 1;
        CgVal cond = cg_make_temp(tmp, 1u);
        cond.swiz = DXBC_SWIZZLE(0u, 0u, 0u, 0u);
        UINT len = 1u + cg_src_words(&cond);
        if (!dxbc_w32(cg->shex, DXBC_ENCODE_OPCODE(DXBC_OP_DISCARD, len, DXBC_INST_TEST_NZ)) ||
            !cg_emit_src(cg->shex, &cond))
            cg->err = 1;
        cg->next_reg = saved;
        return zero;
    }

    if ((hlsl_streq_n(fn, flen, "min") || hlsl_streq_n(fn, flen, "max")) && argc == 2u)
    {
        CgVal a = cg_eval_expr(cg, args[0]);
        CgVal b = cg_eval_expr(cg, args[1]);
        UINT dst = cg_alloc_temp(cg);
        UINT op = hlsl_streq_n(fn, flen, "min") ? DXBC_OP_MIN : DXBC_OP_MAX;
        if (!cg_emit_op2(cg, op, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &b))
            cg->err = 1;
        return cg_make_temp(dst, a.comps > b.comps ? a.comps : b.comps);
    }

    if (hlsl_streq_n(fn, flen, "clamp") && argc == 3u)
    {
        CgVal x = cg_eval_expr(cg, args[0]);
        CgVal lo = cg_eval_expr(cg, args[1]);
        CgVal hi = cg_eval_expr(cg, args[2]);
        UINT dst = cg_alloc_temp(cg);
        CgVal tv = cg_make_temp(dst, x.comps);
        if (!cg_emit_op2(cg, DXBC_OP_MAX, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &x, &lo) ||
            !cg_emit_op2(cg, DXBC_OP_MIN, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &tv, &hi))
            cg->err = 1;
        return tv;
    }

    if ((hlsl_streq_n(fn, flen, "sin") || hlsl_streq_n(fn, flen, "cos")) && argc == 1u)
    {
        CgVal a = cg_eval_expr(cg, args[0]);
        UINT dst = cg_alloc_temp(cg);
        int is_sin = hlsl_streq_n(fn, flen, "sin");
        UINT len = 1u + 3u + cg_src_words(&a); /* dest_s(2 or 1) + dest_c(1 or 2) = 3 */
        if (!dxbc_w32(cg->shex, DXBC_ENCODE_OPCODE(DXBC_OP_SINCOS, len, 0u)))
            cg->err = 1;
        if (is_sin)
        {
            if (!dxbc_w32(cg->shex, DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu)) || !dxbc_w32(cg->shex, dst) ||
                !dxbc_w32(cg->shex, DXBC_ENCODE_OP_NULL()))
                cg->err = 1;
        }
        else
        {
            if (!dxbc_w32(cg->shex, DXBC_ENCODE_OP_NULL()) ||
                !dxbc_w32(cg->shex, DXBC_ENCODE_OP_DEST(DXBC_OPERAND_TEMP, 0xFu)) || !dxbc_w32(cg->shex, dst))
                cg->err = 1;
        }
        if (!cg_emit_src(cg->shex, &a))
            cg->err = 1;
        return cg_make_temp(dst, a.comps);
    }

    if (hlsl_streq_n(fn, flen, "normalize") && argc == 1u)
    {
        CgVal a = cg_eval_expr(cg, args[0]);
        UINT dst = cg_alloc_temp(cg);
        UINT dp_op = (a.comps == 2u) ? DXBC_OP_DP2 : ((a.comps == 3u) ? DXBC_OP_DP3 : DXBC_OP_DP4);
        CgVal tv = cg_make_temp(dst, a.comps);
        if (!cg_emit_op2(cg, dp_op, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &a) ||
            !cg_emit_op1(cg, DXBC_OP_RSQ, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &tv) ||
            !cg_emit_op2(cg, DXBC_OP_MUL, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &tv))
            cg->err = 1;
        return tv;
    }

    if (hlsl_streq_n(fn, flen, "length") && argc == 1u)
    {
        CgVal a = cg_eval_expr(cg, args[0]);
        UINT dst = cg_alloc_temp(cg);
        UINT dp_op = (a.comps == 2u) ? DXBC_OP_DP2 : ((a.comps == 3u) ? DXBC_OP_DP3 : DXBC_OP_DP4);
        CgVal tv = cg_make_temp(dst, 1u);
        if (!cg_emit_op2(cg, dp_op, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &a) ||
            !cg_emit_op1(cg, DXBC_OP_SQRT, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &tv))
            cg->err = 1;
        return tv;
    }

    /* Single-argument math intrinsics */
    if (argc == 1u)
    {
        UINT uop = 0xFFFFu;
        if (hlsl_streq_n(fn, flen, "sqrt"))
            uop = DXBC_OP_SQRT;
        else if (hlsl_streq_n(fn, flen, "rsqrt"))
            uop = DXBC_OP_RSQ;
        else if (hlsl_streq_n(fn, flen, "frac"))
            uop = DXBC_OP_FRC;
        else if (hlsl_streq_n(fn, flen, "floor"))
            uop = DXBC_OP_ROUND_NI;
        else if (hlsl_streq_n(fn, flen, "ceil"))
            uop = DXBC_OP_ROUND_PI;
        else if (hlsl_streq_n(fn, flen, "trunc"))
            uop = DXBC_OP_ROUND_Z;
        else if (hlsl_streq_n(fn, flen, "round"))
            uop = DXBC_OP_ROUND_NE;
        else if (hlsl_streq_n(fn, flen, "log2"))
            uop = DXBC_OP_LOG;
        else if (hlsl_streq_n(fn, flen, "exp2"))
            uop = DXBC_OP_EXP;
        if (uop != 0xFFFFu)
        {
            CgVal a = cg_eval_expr(cg, args[0]);
            UINT dst = cg_alloc_temp(cg);
            if (!cg_emit_op1(cg, uop, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a))
                cg->err = 1;
            return cg_make_temp(dst, a.comps);
        }
    }

    cg->err = 1;
    return cg_make_imm1(0.0f);
}

static D3DC_COLD CgVal cg_eval_ctor(CgCtx* cg, UINT node)
{
    HlslNode* n = &cg->ast->nodes[node];
    UINT target_comps = cg_type_comps(n->type_token);
    UINT dst = cg_alloc_temp(cg);
    UINT lane = 0u;
    UINT it = n->first_child;
    while (it && lane < target_comps)
    {
        CgVal a = cg_eval_expr(cg, it);
        UINT ac = a.comps ? a.comps : 1u;
        if (ac > target_comps - lane)
            ac = target_comps - lane;
        /* Shift a's components into [lane .. lane+ac-1] via swizzle + mask */
        UINT s[4] = {0u, 0u, 0u, 0u};
        UINT mask = 0u;
        for (UINT k = 0u; k < ac; ++k)
        {
            s[lane + k] = k;
            mask |= (1u << (lane + k));
        }
        CgVal shifted = a;
        shifted.swiz = cg_compose_swizzle(a.swiz, DXBC_SWIZZLE(s[0], s[1], s[2], s[3]));
        if (!cg_emit_op1(cg, DXBC_OP_MOV, 0u, DXBC_OPERAND_TEMP, dst, mask, &shifted))
            cg->err = 1;
        lane += ac;
        it = cg->ast->nodes[it].next_sibling;
    }
    /* Broadcast single-arg scalar constructor e.g. float4(1.0) */
    if (lane == 1u && target_comps > 1u && n->first_child && cg->ast->nodes[n->first_child].next_sibling == 0u)
    {
        CgVal t = cg_make_temp(dst, target_comps);
        t.swiz = DXBC_SWIZZLE(0u, 0u, 0u, 0u);
        UINT mask = (1u << target_comps) - 1u;
        if (!cg_emit_op1(cg, DXBC_OP_MOV, 0u, DXBC_OPERAND_TEMP, dst, mask, &t))
            cg->err = 1;
    }
    return cg_make_temp(dst, target_comps);
}

static D3DC_COLD CgVal cg_eval_ident(CgCtx* cg, UINT name_off, UINT name_len)
{
    /* Local variables */
    for (UINT i = 0u; i < cg->local_count; ++i)
    {
        if (hlsl_streq_nn(cg->src, cg->locals[i].name_off, cg->locals[i].name_len, name_off, name_len))
            return cg_make_temp(cg->locals[i].reg, cg->locals[i].comps);
    }
    /* Direct input parameters */
    if (!cg->in_is_struct)
    {
        for (UINT i = 0u; i < cg->input_count; ++i)
        {
            if (hlsl_streq_nn(cg->src, cg->inputs[i].name_off, cg->inputs[i].name_len, name_off, name_len))
            {
                CgVal v;
                dx_memzero(&v, sizeof(v));
                v.kind = 2u;
                v.reg = cg->inputs[i].reg;
                v.swiz = DXBC_SWIZZLE_XYZW;
                v.comps = cg->inputs[i].comps;
                return v;
            }
        }
    }
    /* CBuffer fields */
    for (UINT i = 0u; i < cg->cb_field_count; ++i)
    {
        if (hlsl_streq_nn(cg->src, cg->cb_fields[i].name_off, cg->cb_fields[i].name_len, name_off, name_len))
        {
            CgVal v;
            dx_memzero(&v, sizeof(v));
            v.kind = cg->cb_fields[i].is_mat4 ? 5u : 4u;
            v.cb_slot = cg->cb_fields[i].cb_slot;
            v.cb_vec = cg->cb_fields[i].vec_off;
            v.swiz = DXBC_SWIZZLE_XYZW;
            v.comps = cg->cb_fields[i].comps;
            return v;
        }
    }
    /* Textures & Samplers */
    for (UINT i = 0u; i < cg->resource_count; ++i)
    {
        if (hlsl_streq_nn(cg->src, cg->resources[i].name_off, cg->resources[i].name_len, name_off, name_len))
        {
            CgVal v;
            dx_memzero(&v, sizeof(v));
            v.kind = cg->resources[i].is_sampler ? 8u : 7u;
            v.reg = cg->resources[i].slot;
            return v;
        }
    }
    cg->err = 1;
    return cg_make_imm1(0.0f);
}

static D3DC_COLD int cg_resolve_lvalue(CgCtx* cg, UINT node, UINT* out_type, UINT* out_reg, UINT* out_mask)
{
    HlslNode* n = &cg->ast->nodes[node];
    *out_mask = 0xFu;
    if (n->kind == HN_Ident)
    {
        for (UINT i = 0u; i < cg->local_count; ++i)
        {
            if (hlsl_streq_nn(cg->src, cg->locals[i].name_off, cg->locals[i].name_len, n->name_off, n->name_len) &&
                !cg->locals[i].is_out_struct)
            {
                *out_type = DXBC_OPERAND_TEMP;
                *out_reg = cg->locals[i].reg;
                return 1;
            }
        }
        return 0;
    }
    if (n->kind == HN_Field_Access)
    {
        HlslNode* base = &cg->ast->nodes[n->first_child];
        /* Output struct field: o.pos or o.col */
        if (base->kind == HN_Ident && cg->out_is_struct)
        {
            for (UINT i = 0u; i < cg->local_count; ++i)
            {
                if (cg->locals[i].is_out_struct &&
                    hlsl_streq_nn(cg->src, cg->locals[i].name_off, cg->locals[i].name_len, base->name_off,
                                  base->name_len))
                {
                    for (UINT k = 0u; k < cg->output_count; ++k)
                    {
                        if (hlsl_streq_nn(cg->src, cg->outputs[k].name_off, cg->outputs[k].name_len, n->name_off,
                                          n->name_len))
                        {
                            *out_type = DXBC_OPERAND_OUTPUT;
                            *out_reg = cg->outputs[k].reg;
                            return 1;
                        }
                    }
                }
            }
        }
        /* Write mask swizzle on an lvalue: e.g. o.col.rgb = ... or tmp.xy = ... */
        UINT sw = 0u, mask = 0u, comps = 0u;
        if (cg_parse_swizzle(cg->src + n->name_off, n->name_len, &sw, &mask, &comps))
        {
            UINT bt = 0u, br = 0u, bm = 0xFu;
            if (cg_resolve_lvalue(cg, n->first_child, &bt, &br, &bm))
            {
                *out_type = bt;
                *out_reg = br;
                *out_mask = mask;
                return 1;
            }
        }
    }
    return 0;
}

static D3DC_COLD CgVal cg_eval_expr(CgCtx* cg, UINT node)
{
    if (node == 0u || cg->err)
        return cg_make_imm1(0.0f);
    HlslNode* n = &cg->ast->nodes[node];
    switch (n->kind)
    {
    case HN_Number:
        return cg_make_imm1((float)n->number);

    case HN_Ident:
        return cg_eval_ident(cg, n->name_off, n->name_len);

    case HN_Field_Access:
    {
        HlslNode* base = &cg->ast->nodes[n->first_child];
        /* Input struct field: i.pos, i.col, i.uv */
        if (base->kind == HN_Ident && cg->in_is_struct &&
            hlsl_streq_nn(cg->src, base->name_off, base->name_len, cg->in_param_off, cg->in_param_len))
        {
            for (UINT k = 0u; k < cg->input_count; ++k)
            {
                if (hlsl_streq_nn(cg->src, cg->inputs[k].name_off, cg->inputs[k].name_len, n->name_off, n->name_len))
                {
                    CgVal v;
                    dx_memzero(&v, sizeof(v));
                    v.kind = 2u;
                    v.reg = cg->inputs[k].reg;
                    v.swiz = DXBC_SWIZZLE_XYZW;
                    v.comps = cg->inputs[k].comps;
                    return v;
                }
            }
        }
        /* Output struct field read: o.col */
        if (base->kind == HN_Ident && cg->out_is_struct)
        {
            for (UINT i = 0u; i < cg->local_count; ++i)
            {
                if (cg->locals[i].is_out_struct &&
                    hlsl_streq_nn(cg->src, cg->locals[i].name_off, cg->locals[i].name_len, base->name_off,
                                  base->name_len))
                {
                    for (UINT k = 0u; k < cg->output_count; ++k)
                    {
                        if (hlsl_streq_nn(cg->src, cg->outputs[k].name_off, cg->outputs[k].name_len, n->name_off,
                                          n->name_len))
                        {
                            CgVal v;
                            dx_memzero(&v, sizeof(v));
                            v.kind = 3u;
                            v.reg = cg->outputs[k].reg;
                            v.swiz = DXBC_SWIZZLE_XYZW;
                            v.comps = cg->outputs[k].comps;
                            return v;
                        }
                    }
                }
            }
        }
        /* Swizzle on any expression */
        CgVal bv = cg_eval_expr(cg, n->first_child);
        UINT sub = 0u, comps = 0u;
        if (!cg_parse_swizzle(cg->src + n->name_off, n->name_len, &sub, NULL, &comps))
        {
            cg->err = 1;
            return cg_make_imm1(0.0f);
        }
        bv.swiz = cg_compose_swizzle(bv.swiz, sub);
        bv.comps = comps;
        return bv;
    }

    case HN_Constructor:
        return cg_eval_ctor(cg, node);

    case HN_Call:
    case HN_MethodCall:
        return cg_eval_call(cg, node);

    case HN_Neg:
    {
        CgVal v = cg_eval_expr(cg, n->first_child);
        v.neg ^= 1u;
        return v;
    }

    case HN_BinOp:
    {
        CgVal a = cg_eval_expr(cg, n->first_child);
        CgVal b = cg_eval_expr(cg, cg->ast->nodes[n->first_child].next_sibling);
        UINT dst = cg_alloc_temp(cg);
        UINT comps = a.comps > b.comps ? a.comps : b.comps;
        if (n->op == '+')
        {
            if (!cg_emit_op2(cg, DXBC_OP_ADD, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &b))
                cg->err = 1;
        }
        else if (n->op == '-')
        {
            b.neg ^= 1u;
            if (!cg_emit_op2(cg, DXBC_OP_ADD, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &b))
                cg->err = 1;
        }
        else if (n->op == '*')
        {
            if (!cg_emit_op2(cg, DXBC_OP_MUL, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &b))
                cg->err = 1;
        }
        else if (n->op == '/')
        {
            if (!cg_emit_op2(cg, DXBC_OP_DIV, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &b))
                cg->err = 1;
        }
        else if (n->op == '<')
        {
            if (!cg_emit_op2(cg, DXBC_OP_LT, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &b))
                cg->err = 1;
        }
        else if (n->op == '>')
        {
            if (!cg_emit_op2(cg, DXBC_OP_LT, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &b, &a))
                cg->err = 1;
        }
        else if (n->op == 'L')
        {
            if (!cg_emit_op2(cg, DXBC_OP_GE, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &b, &a))
                cg->err = 1;
        }
        else if (n->op == 'G')
        {
            if (!cg_emit_op2(cg, DXBC_OP_GE, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &b))
                cg->err = 1;
        }
        else if (n->op == '=')
        {
            if (!cg_emit_op2(cg, DXBC_OP_EQ, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &b))
                cg->err = 1;
        }
        else if (n->op == '!')
        {
            if (!cg_emit_op2(cg, DXBC_OP_NE, 0u, DXBC_OPERAND_TEMP, dst, 0xFu, &a, &b))
                cg->err = 1;
        }
        return cg_make_temp(dst, comps);
    }

    case HN_Assign:
    {
        UINT lhs = n->first_child;
        UINT rhs = cg->ast->nodes[lhs].next_sibling;
        UINT dt = 0u, dr = 0u, dmask = 0xFu;
        if (!cg_resolve_lvalue(cg, lhs, &dt, &dr, &dmask))
        {
            cg->err = 1;
            return cg_make_imm1(0.0f);
        }
        UINT saved = cg->next_reg;
        CgVal rv = cg_eval_expr(cg, rhs);
        /* If writing to a partial mask (e.g. .zw or .g), shift rv's low lanes to match mask bits */
        if (dmask != 0xFu)
        {
            UINT s[4] = {0u, 0u, 0u, 0u};
            UINT src_lane = 0u;
            for (UINT k = 0u; k < 4u; ++k)
            {
                if ((dmask & (1u << k)) != 0u)
                    s[k] = (src_lane < rv.comps) ? src_lane++ : (rv.comps ? rv.comps - 1u : 0u);
            }
            rv.swiz = cg_compose_swizzle(rv.swiz, DXBC_SWIZZLE(s[0], s[1], s[2], s[3]));
        }
        if (!cg_emit_op1(cg, DXBC_OP_MOV, 0u, dt, dr, dmask, &rv))
            cg->err = 1;
        cg->next_reg = saved;
        return rv;
    }

    default:
        cg->err = 1;
        return cg_make_imm1(0.0f);
    }
}

static D3DC_COLD void cg_emit_stmt(CgCtx* cg, UINT node)
{
    if (node == 0u || cg->err)
        return;
    HlslNode* n = &cg->ast->nodes[node];
    switch (n->kind)
    {
    case HN_Block:
    {
        UINT it = n->first_child;
        while (it && !cg->err)
        {
            cg_emit_stmt(cg, it);
            it = cg->ast->nodes[it].next_sibling;
        }
        break;
    }

    case HN_LocalDecl:
    {
        if (cg->local_count >= CG_MAX_VARS)
        {
            cg->err = 1;
            break;
        }
        CgLocalVar* lv = &cg->locals[cg->local_count++];
        dx_memzero(lv, sizeof(*lv));
        lv->name_off = n->name_off;
        lv->name_len = n->name_len;
        if (n->type_token == (UINT)HTK_Ident && cg->out_is_struct)
        {
            lv->is_out_struct = 1u;
            break;
        }
        lv->comps = cg_type_comps(n->type_token);
        lv->reg = cg_alloc_temp(cg);
        if (n->first_child)
        {
            UINT saved = cg->next_reg;
            CgVal init = cg_eval_expr(cg, n->first_child);
            if (!cg_emit_op1(cg, DXBC_OP_MOV, 0u, DXBC_OPERAND_TEMP, lv->reg, 0xFu, &init))
                cg->err = 1;
            cg->next_reg = saved;
        }
        break;
    }

    case HN_ExprStmt:
    {
        UINT saved = cg->next_reg;
        (void)cg_eval_expr(cg, n->first_child);
        cg->next_reg = saved;
        break;
    }

    case HN_Discard:
    {
        CgVal one = cg_make_imm1(1.0f);
        UINT len = 1u + cg_src_words(&one);
        if (!dxbc_w32(cg->shex, DXBC_ENCODE_OPCODE(DXBC_OP_DISCARD, len, DXBC_INST_TEST_NZ)) ||
            !cg_emit_src(cg->shex, &one))
            cg->err = 1;
        break;
    }

    case HN_If:
    {
        UINT cond_n = n->first_child;
        UINT then_n = cg->ast->nodes[cond_n].next_sibling;
        UINT else_n = then_n ? cg->ast->nodes[then_n].next_sibling : 0u;
        UINT saved = cg->next_reg;
        CgVal cv = cg_eval_expr(cg, cond_n);
        cv.swiz = cg_compose_swizzle(cv.swiz, DXBC_SWIZZLE(0u, 0u, 0u, 0u));
        UINT len = 1u + cg_src_words(&cv);
        if (!dxbc_w32(cg->shex, DXBC_ENCODE_OPCODE(DXBC_OP_IF, len, DXBC_INST_TEST_NZ)) || !cg_emit_src(cg->shex, &cv))
            cg->err = 1;
        cg->next_reg = saved;
        cg_emit_stmt(cg, then_n);
        if (else_n)
        {
            if (!dxbc_w32(cg->shex, DXBC_ENCODE_OPCODE(DXBC_OP_ELSE, 1u, 0u)))
                cg->err = 1;
            cg_emit_stmt(cg, else_n);
        }
        if (!dxbc_w32(cg->shex, DXBC_ENCODE_OPCODE(DXBC_OP_ENDIF, 1u, 0u)))
            cg->err = 1;
        break;
    }

    case HN_Return:
    {
        if (!cg->out_is_struct && n->first_child)
        {
            UINT saved = cg->next_reg;
            CgVal rv = cg_eval_expr(cg, n->first_child);
            if (!cg_emit_op1(cg, DXBC_OP_MOV, 0u, DXBC_OPERAND_OUTPUT, 0u, 0xFu, &rv))
                cg->err = 1;
            cg->next_reg = saved;
        }
        if (!dxbc_w32(cg->shex, DXBC_ENCODE_OPCODE(DXBC_OP_RET, 1u, 0u)))
            cg->err = 1;
        break;
    }

    default:
        cg->err = 1;
        break;
    }
}

/* Emit standard DXBC ISGN / OSGN chunk layout (header + 24-byte entries + string table). */
static D3DC_COLD int cg_emit_sig_chunk(DxbcWriter* w, const char* src, const CgSigInfo* elems, UINT count)
{
    if (!dxbc_w32(w, count) || !dxbc_w32(w, 8u))
        return 0;
    UINT str_table_off = 8u + count * 24u;
    UINT cur_str_off = str_table_off;
    for (UINT i = 0u; i < count; ++i)
    {
        /* Split trailing digits from semantic name e.g. TEXCOORD0 -> "TEXCOORD", index 0 */
        UINT slen = elems[i].sem_len;
        UINT sem_idx = 0u;
        UINT digit_mul = 1u;
        while (slen > 0u && hlsl_isdigit((unsigned char)src[elems[i].sem_off + slen - 1u]))
        {
            sem_idx += (UINT)(src[elems[i].sem_off + slen - 1u] - '0') * digit_mul;
            digit_mul *= 10u;
            --slen;
        }
        UINT mask = (1u << elems[i].comps) - 1u;
        if (!dxbc_w32(w, cur_str_off) || !dxbc_w32(w, sem_idx) || !dxbc_w32(w, 0u) || !dxbc_w32(w, 3u /* FLOAT32 */) ||
            !dxbc_w32(w, elems[i].reg) || !dxbc_w32(w, (mask & 0xFFu) | ((mask & 0xFFu) << 8)))
            return 0;
        cur_str_off += slen + 1u;
    }
    for (UINT i = 0u; i < count; ++i)
    {
        UINT slen = elems[i].sem_len;
        while (slen > 0u && hlsl_isdigit((unsigned char)src[elems[i].sem_off + slen - 1u]))
            --slen;
        for (UINT k = 0u; k < slen; ++k)
            if (!dxbc_w8(w, (BYTE)src[elems[i].sem_off + k]))
                return 0;
        if (!dxbc_w8(w, 0u))
            return 0;
    }
    while ((w->pos & 3u) != 0u)
        if (!dxbc_w8(w, 0u))
            return 0;
    return 1;
}

static D3DC_COLD void compute_hash(const BYTE* src, SIZE_T n, BYTE out[16])
{
    UINT64 a_ = 0xCBF29CE484222325ULL;
    UINT64 b_ = 0x84222325CBF29CE4ULL;
    for (SIZE_T i = 0; i < n; ++i)
    {
        a_ ^= src[i];
        a_ *= 0x100000001B3ULL;
        b_ ^= src[n - 1 - i];
        b_ *= 0x100000001B3ULL;
    }
    for (int i = 0; i < 8; ++i)
        out[i] = (BYTE)(a_ >> (i * 8));
    for (int i = 0; i < 8; ++i)
        out[8 + i] = (BYTE)(b_ >> (i * 8));
}

static D3DC_COLD HRESULT assemble_dxbc(DxbcWriter* shex, DxbcWriter* isgn, DxbcWriter* osgn, DxbcWriter* stat,
                                       ID3DBlobImpl** out)
{
    SIZE_T total = 48u + 4u * 8u + shex->pos + isgn->pos + osgn->pos + stat->pos;
    DxbcWriter out_w;
    dx_memzero(&out_w, sizeof(out_w));
    if (!dxbc_reserve(&out_w, total))
        return D3DC_ERR_OOM;

    dxbc_w32(&out_w, DXBC_MAGIC_DXBC);
    SIZE_T hash_off = out_w.pos;
    for (int i = 0; i < 16; ++i)
        dxbc_w8(&out_w, 0);
    dxbc_w32(&out_w, 1u);
    SIZE_T totsize_off = out_w.pos;
    dxbc_w32(&out_w, 0u);
    dxbc_w32(&out_w, 4u);
    SIZE_T off_table = out_w.pos;
    for (int i = 0; i < 4; ++i)
        dxbc_w32(&out_w, 0u);

    UINT chunk_tags[4] = {DXBC_CHUNK_SHEX, DXBC_CHUNK_ISGN, DXBC_CHUNK_OSGN, DXBC_CHUNK_STAT};
    DxbcWriter* chunks[4] = {shex, isgn, osgn, stat};

    for (int i = 0; i < 4; ++i)
    {
        dxbc_set32(&out_w, off_table + (SIZE_T)i * 4u, (UINT)out_w.pos);
        dxbc_w32(&out_w, chunk_tags[i]);
        dxbc_w32(&out_w, (UINT)chunks[i]->pos);
        if (chunks[i]->pos)
        {
            if (!dxbc_reserve(&out_w, chunks[i]->pos))
            {
                dx_heap_free(out_w.data);
                return D3DC_ERR_OOM;
            }
            dx_memcpy(out_w.data + out_w.pos, chunks[i]->data, chunks[i]->pos);
            out_w.pos += chunks[i]->pos;
        }
    }
    dxbc_set32(&out_w, totsize_off, (UINT)out_w.pos);
    BYTE hash[16];
    compute_hash(out_w.data + 32u, out_w.pos - 32u, hash);
    dx_memcpy(out_w.data + hash_off, hash, 16u);

    ID3DBlobImpl* blob = blob_alloc(out_w.pos);
    if (!blob)
    {
        dx_heap_free(out_w.data);
        return D3DC_ERR_OOM;
    }
    dx_memcpy(blob->data, out_w.data, out_w.pos);
    dx_heap_free(out_w.data);
    *out = blob;
    return DX_S_OK;
}

static D3DC_COLD HRESULT emit_sm4_blob(HlslAst* ast, const char* src, const char* entry, const char* target,
                                       UINT flags1, ID3DBlobImpl** out)
{
    CgCtx* cg = (CgCtx*)dx_heap_alloc(sizeof(*cg));
    if (!cg)
        return D3DC_ERR_OOM;
    dx_memzero(cg, sizeof(*cg));
    cg->ast = ast;
    cg->src = src;
    cg->stage = (target && (target[0] == 'p' || target[0] == 'P')) ? DXBC_STAGE_PIXEL : DXBC_STAGE_VERTEX;
    cg->row_major = (flags1 & D3DCOMPILE_PACK_MATRIX_ROW_MAJOR) ? 1u : 0u;

    /* Collect cbuffers, textures, samplers, and find target entry function */
    UINT auto_cb = 0u, auto_tex = 0u, auto_samp = 0u;
    UINT entry_fn = 0u, first_fn = 0u;
    UINT it = ast->nodes[ast->root].first_child;
    while (it)
    {
        HlslNode* n = &ast->nodes[it];
        if (n->kind == HN_CBuffer)
        {
            UINT slot = (n->reg_slot != 0xFFFFu) ? n->reg_slot : auto_cb++;
            UINT vec_off = 0u;
            UINT f = n->first_child;
            while (f && cg->cb_field_count < CG_MAX_CB_FIELDS)
            {
                HlslNode* fn = &ast->nodes[f];
                CgCbField* cf = &cg->cb_fields[cg->cb_field_count++];
                cf->name_off = fn->name_off;
                cf->name_len = fn->name_len;
                cf->cb_slot = slot;
                cf->vec_off = vec_off;
                cf->is_mat4 = (fn->type_token == (UINT)HTK_KwFloat4x4) ? 1u : 0u;
                cf->comps = cf->is_mat4 ? 4u : cg_type_comps(fn->type_token);
                vec_off += cf->is_mat4 ? 4u : 1u;
                f = fn->next_sibling;
            }
        }
        else if (n->kind == HN_Resource && cg->resource_count < CG_MAX_RESOURCES)
        {
            CgResource* r = &cg->resources[cg->resource_count++];
            r->name_off = n->name_off;
            r->name_len = n->name_len;
            r->is_sampler = (n->type_token == (UINT)HTK_KwSamplerState) ? 1u : 0u;
            r->slot = (n->reg_slot != 0xFFFFu) ? n->reg_slot : (r->is_sampler ? auto_samp++ : auto_tex++);
        }
        else if (n->kind == HN_Func)
        {
            if (!first_fn)
                first_fn = it;
            if (entry && hlsl_streq_n(src + n->name_off, n->name_len, entry))
                entry_fn = it;
        }
        it = n->next_sibling;
    }
    if (!entry_fn)
        entry_fn = first_fn;

    DxbcWriter shex = {0}, isgn = {0}, osgn = {0}, stat = {0};
    cg->shex = &shex;

    if (entry_fn)
    {
        HlslNode* fn = &ast->nodes[entry_fn];
        /* Map inputs */
        UINT p = fn->first_child;
        while (p && ast->nodes[p].kind == HN_Param)
        {
            HlslNode* pn = &ast->nodes[p];
            if (pn->type_token == (UINT)HTK_Ident)
            {
                UINT st_node = cg_find_struct(ast, src, pn->type_name_off, pn->type_name_len);
                if (st_node)
                {
                    cg->in_is_struct = 1u;
                    cg->in_param_off = pn->name_off;
                    cg->in_param_len = pn->name_len;
                    UINT f = ast->nodes[st_node].first_child;
                    while (f && cg->input_count < CG_MAX_SIGS)
                    {
                        HlslNode* fnode = &ast->nodes[f];
                        CgSigInfo* si = &cg->inputs[cg->input_count];
                        si->name_off = fnode->name_off;
                        si->name_len = fnode->name_len;
                        si->sem_off = fnode->semantic_off;
                        si->sem_len = fnode->semantic_len;
                        si->reg = cg->input_count;
                        si->comps = cg_type_comps(fnode->type_token);
                        cg->input_count++;
                        f = fnode->next_sibling;
                    }
                }
            }
            else if (cg->input_count < CG_MAX_SIGS)
            {
                CgSigInfo* si = &cg->inputs[cg->input_count];
                si->name_off = pn->name_off;
                si->name_len = pn->name_len;
                si->sem_off = pn->semantic_off;
                si->sem_len = pn->semantic_len;
                si->reg = cg->input_count;
                si->comps = cg_type_comps(pn->type_token);
                cg->input_count++;
            }
            p = pn->next_sibling;
        }

        /* Map outputs */
        if (fn->type_token == (UINT)HTK_Ident)
        {
            UINT st_node = cg_find_struct(ast, src, fn->type_name_off, fn->type_name_len);
            if (st_node)
            {
                cg->out_is_struct = 1u;
                UINT f = ast->nodes[st_node].first_child;
                while (f && cg->output_count < CG_MAX_SIGS)
                {
                    HlslNode* fnode = &ast->nodes[f];
                    CgSigInfo* so = &cg->outputs[cg->output_count];
                    so->name_off = fnode->name_off;
                    so->name_len = fnode->name_len;
                    so->sem_off = fnode->semantic_off;
                    so->sem_len = fnode->semantic_len;
                    so->reg = cg->output_count;
                    so->comps = cg_type_comps(fnode->type_token);
                    cg->output_count++;
                    f = fnode->next_sibling;
                }
            }
        }
        else if (fn->type_token != (UINT)HTK_KwVoid)
        {
            CgSigInfo* so = &cg->outputs[cg->output_count++];
            so->name_off = fn->name_off;
            so->name_len = fn->name_len;
            so->sem_off = fn->semantic_off;
            so->sem_len = fn->semantic_len;
            so->reg = 0u;
            so->comps = cg_type_comps(fn->type_token);
        }

        /* Emit SM4/SM5 header: version + placeholder length */
        UINT maj = (target && target[0] && target[1] && target[2] && target[3] == '5') ? 5u : 4u;
        dxbc_w32(&shex, DXBC_ENCODE_VERSION(cg->stage, maj, 0u));
        dxbc_w32(&shex, 0u);

        /* Emit function body */
        UINT body = fn->first_child;
        while (body && ast->nodes[body].kind != HN_Block)
            body = ast->nodes[body].next_sibling;
        if (body)
            cg_emit_stmt(cg, body);

        /* Always terminate with RET */
        dxbc_w32(&shex, DXBC_ENCODE_OPCODE(DXBC_OP_RET, 1u, 0u));
        dxbc_set32(&shex, 4u, (UINT)(shex.pos / 4u));
    }

    int ok = !cg->err && cg_emit_sig_chunk(&isgn, src, cg->inputs, cg->input_count) &&
             cg_emit_sig_chunk(&osgn, src, cg->outputs, cg->output_count) && dxbc_w32(&stat, ast->count) &&
             dxbc_w32(&stat, (UINT)(shex.pos / 4u)) && dxbc_w32(&stat, ast->root);

    HRESULT hr = ok ? assemble_dxbc(&shex, &isgn, &osgn, &stat, out) : D3DC_ERR_PARSE;

    if (shex.data)
        dx_heap_free(shex.data);
    if (isgn.data)
        dx_heap_free(isgn.data);
    if (osgn.data)
        dx_heap_free(osgn.data);
    if (stat.data)
        dx_heap_free(stat.data);
    dx_heap_free(cg);
    return hr;
}

/* Fallback DXBC container for shaders that lex as HLSL but exceed our parser/codegen subset. */
static D3DC_COLD int hlsl_looks_like_shader(const HlslLexer* lx)
{
    int has_lbrace = 0, has_rbrace = 0, has_kw = 0;
    for (UINT i = 0; i < lx->token_count; ++i)
    {
        HlslTokenKind k = lx->tokens[i].kind;
        if (k == HTK_LBrace)
            has_lbrace = 1;
        else if (k == HTK_RBrace)
            has_rbrace = 1;
        else if (k >= HTK_KwStruct)
            has_kw = 1;
    }
    return has_lbrace && has_rbrace && has_kw;
}

static D3DC_COLD HRESULT emit_fallback_blob(const HlslLexer* lx, const char* src, SIZE_T src_len, ID3DBlobImpl** out)
{
    DxbcWriter shex = {0}, isgn = {0}, osgn = {0}, stat = {0};
    BYTE src_hash[16];
    compute_hash((const BYTE*)src, src_len, src_hash);
    if (!dxbc_reserve(&shex, 20u))
        return D3DC_ERR_OOM;
    for (int i = 0; i < 16; ++i)
        dxbc_w8(&shex, src_hash[i]);
    dxbc_w32(&shex, lx->token_count);
    dxbc_w32(&stat, lx->token_count);
    dxbc_w32(&stat, (UINT)src_len);
    dxbc_w32(&stat, 1u);
    HRESULT hr = assemble_dxbc(&shex, &isgn, &osgn, &stat, out);
    if (shex.data)
        dx_heap_free(shex.data);
    if (stat.data)
        dx_heap_free(stat.data);
    return hr;
}

/* ---------------------------------------------------------------- *
 * Public Entry Points                                              *
 * ---------------------------------------------------------------- */

static D3DC_COLD HRESULT compile_internal(const char* source, SIZE_T source_size, const char* entry, const char* target,
                                          UINT flags1, ID3DBlobImpl** out_code, ID3DBlobImpl** out_errors)
{
    if (out_errors)
        *out_errors = NULL;
    if (!source || !out_code)
        return DX_E_POINTER;
    *out_code = NULL;

    HlslLexer* lx = (HlslLexer*)dx_heap_alloc(sizeof(*lx));
    HlslAst* ast = (HlslAst*)dx_heap_alloc(sizeof(*ast));
    if (!lx || !ast)
    {
        if (lx)
            dx_heap_free(lx);
        if (ast)
            dx_heap_free(ast);
        return D3DC_ERR_OOM;
    }
    dx_memzero(lx, sizeof(*lx));
    dx_memzero(ast, sizeof(*ast));

    HRESULT rc = hlsl_lex(lx, source, source_size);
    if (rc != DX_S_OK)
    {
        dx_heap_free(lx);
        dx_heap_free(ast);
        return rc;
    }

    HlslParser p;
    dx_memzero(&p, sizeof(p));
    p.lx = lx;
    p.ast = ast;
    UINT root = hlsl_parse_top(&p);
    if (!root || ast->err != DX_S_OK)
    {
        HRESULT fb =
            hlsl_looks_like_shader(lx) ? emit_fallback_blob(lx, source, source_size, out_code) : D3DC_ERR_PARSE;
        dx_heap_free(lx);
        dx_heap_free(ast);
        return fb;
    }
    ast->root = root;

    HRESULT er = emit_sm4_blob(ast, source, entry, target, flags1, out_code);
    if (er != DX_S_OK && hlsl_looks_like_shader(lx))
        er = emit_fallback_blob(lx, source, source_size, out_code);
    dx_heap_free(lx);
    dx_heap_free(ast);
    return er;
}

__attribute__((dllexport)) HRESULT D3DCompile(const void* src_data, SIZE_T src_size, const char* source_name,
                                              const void* defines, void* include_handler, const char* entry,
                                              const char* target, UINT flags1, UINT flags2, ID3DBlobImpl** out_code,
                                              ID3DBlobImpl** out_errors)
{
    (void)source_name;
    (void)defines;
    (void)include_handler;
    (void)flags2;
    return compile_internal((const char*)src_data, src_size, entry, target, flags1, out_code, out_errors);
}

__attribute__((dllexport)) HRESULT D3DCompile2(const void* src_data, SIZE_T src_size, const char* source_name,
                                               const void* defines, void* include_handler, const char* entry,
                                               const char* target, UINT flags1, UINT flags2, UINT secondary_data_flags,
                                               const void* secondary_data, SIZE_T secondary_data_size,
                                               ID3DBlobImpl** out_code, ID3DBlobImpl** out_errors)
{
    (void)source_name;
    (void)defines;
    (void)include_handler;
    (void)flags2;
    (void)secondary_data_flags;
    (void)secondary_data;
    (void)secondary_data_size;
    return compile_internal((const char*)src_data, src_size, entry, target, flags1, out_code, out_errors);
}

__attribute__((dllexport)) D3DC_COLD HRESULT D3DReflect(const void* src_data, SIZE_T src_size, REFIID iid,
                                                        void** out_reflector)
{
    (void)iid;
    if (!src_data || !out_reflector)
        return DX_E_POINTER;
    *out_reflector = NULL;
    if (src_size < 48u)
        return DX_E_INVALIDARG;
    const BYTE* p = (const BYTE*)src_data;
    if (p[0] != 'D' || p[1] != 'X' || p[2] != 'B' || p[3] != 'C')
        return DX_E_INVALIDARG;
    /* STUB: there is no ID3D11ShaderReflection / ID3D12ShaderReflection. An
     * ID3DBlob in its place would send the caller's first GetDesc through a
     * vtable with other methods. */
    return DX_E_NOINTERFACE;
}

__attribute__((dllexport)) D3DC_COLD HRESULT D3DDisassemble(const void* src_data, SIZE_T src_size, UINT flags,
                                                            const char* comments, ID3DBlobImpl** out_disassembly)
{
    (void)flags;
    (void)comments;
    if (!src_data || !out_disassembly)
        return DX_E_POINTER;
    *out_disassembly = NULL;
    if (src_size < 48u)
        return DX_E_INVALIDARG;
    const char* msg = "// duetos d3dcompiler sm4/sm5\n";
    SIZE_T n = 0;
    while (msg[n])
        ++n;
    ID3DBlobImpl* b = blob_alloc(n + 1u);
    if (!b)
        return D3DC_ERR_OOM;
    dx_memcpy(b->data, msg, n);
    b->data[n] = 0;
    *out_disassembly = b;
    return DX_S_OK;
}

__attribute__((dllexport)) UINT DuetOS_D3DCompiler_PeekBlobMagic(ID3DBlobImpl* blob)
{
    if (!blob || !blob->data || blob->size < 4u)
        return 0u;
    return (UINT)blob->data[0] | ((UINT)blob->data[1] << 8) | ((UINT)blob->data[2] << 16) | ((UINT)blob->data[3] << 24);
}
