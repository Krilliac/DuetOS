/*
 * userland/libs/dx_sdk_layout.h -- x64 layouts of the DirectX SDK structures
 * the d3d9, d3d12 and ddraw DLLs exchange with programs.
 *
 * The DLLs read and write through these types instead of hand-counted byte
 * offsets. Two checks keep them right: the asserts below on every build, and
 * those in d3d12_smoke, d3d9_smoke and ddraw_smoke, which compare these types
 * with the mingw-w64 SDK headers.
 *
 * Plain C types only: this is included next to <windows.h> as well as in the
 * freestanding DLLs.
 */
#pragma once

#define DX_LAYOUT(type, field, offset)                                                                                 \
    _Static_assert(__builtin_offsetof(type, field) == (offset), #type "::" #field " offset")

/* ---- Direct3D 12 (d3d12.h) ---- */

typedef struct SdkD3D12ShaderBytecode
{
    const void* pShaderBytecode;
    unsigned long long BytecodeLength;
} SdkD3D12ShaderBytecode;

typedef struct SdkD3D12RenderTargetBlend
{
    int BlendEnable;
    int LogicOpEnable;
    unsigned int SrcBlend;
    unsigned int DestBlend;
    unsigned int BlendOp;
    unsigned int SrcBlendAlpha;
    unsigned int DestBlendAlpha;
    unsigned int BlendOpAlpha;
    unsigned int LogicOp;
    unsigned char RenderTargetWriteMask;
} SdkD3D12RenderTargetBlend;

typedef struct SdkD3D12Blend
{
    int AlphaToCoverageEnable;
    int IndependentBlendEnable;
    SdkD3D12RenderTargetBlend RenderTarget[8];
} SdkD3D12Blend;

typedef struct SdkD3D12Rasterizer
{
    unsigned int FillMode;
    unsigned int CullMode; /* 1 none, 2 front, 3 back */
    int FrontCounterClockwise;
    int DepthBias;
    float DepthBiasClamp;
    float SlopeScaledDepthBias;
    int DepthClipEnable;
    int MultisampleEnable;
    int AntialiasedLineEnable;
    unsigned int ForcedSampleCount;
    unsigned int ConservativeRaster;
} SdkD3D12Rasterizer;

typedef struct SdkD3D12StencilOp
{
    unsigned int StencilFailOp;
    unsigned int StencilDepthFailOp;
    unsigned int StencilPassOp;
    unsigned int StencilFunc;
} SdkD3D12StencilOp;

typedef struct SdkD3D12DepthStencil
{
    int DepthEnable;
    unsigned int DepthWriteMask;
    unsigned int DepthFunc;
    int StencilEnable;
    unsigned char StencilReadMask;
    unsigned char StencilWriteMask;
    SdkD3D12StencilOp FrontFace;
    SdkD3D12StencilOp BackFace;
} SdkD3D12DepthStencil;

typedef struct SdkD3D12InputElement
{
    const char* SemanticName;
    unsigned int SemanticIndex;
    unsigned int Format;
    unsigned int InputSlot;
    unsigned int AlignedByteOffset;
    unsigned int InputSlotClass;
    unsigned int InstanceDataStepRate;
} SdkD3D12InputElement;

typedef struct SdkD3D12GraphicsPipelineState
{
    void* pRootSignature;
    SdkD3D12ShaderBytecode VS;
    SdkD3D12ShaderBytecode PS;
    SdkD3D12ShaderBytecode DS;
    SdkD3D12ShaderBytecode HS;
    SdkD3D12ShaderBytecode GS;
    struct
    {
        const void* pSODeclaration;
        unsigned int NumEntries;
        const unsigned int* pBufferStrides;
        unsigned int NumStrides;
        unsigned int RasterizedStream;
    } StreamOutput;
    SdkD3D12Blend BlendState;
    unsigned int SampleMask;
    SdkD3D12Rasterizer RasterizerState;
    SdkD3D12DepthStencil DepthStencilState;
    struct
    {
        const SdkD3D12InputElement* pInputElementDescs;
        unsigned int NumElements;
    } InputLayout;
    unsigned int IBStripCutValue;
    unsigned int PrimitiveTopologyType;
    unsigned int NumRenderTargets;
    unsigned int RTVFormats[8];
    unsigned int DSVFormat;
    struct
    {
        unsigned int Count;
        unsigned int Quality;
    } SampleDesc;
    unsigned int NodeMask;
    struct
    {
        const void* pCachedBlob;
        unsigned long long CachedBlobSizeInBytes;
    } CachedPSO;
    unsigned int Flags;
} SdkD3D12GraphicsPipelineState;

_Static_assert(sizeof(SdkD3D12InputElement) == 32, "D3D12_INPUT_ELEMENT_DESC size");
_Static_assert(sizeof(SdkD3D12RenderTargetBlend) == 40, "D3D12_RENDER_TARGET_BLEND_DESC size");
_Static_assert(sizeof(SdkD3D12Blend) == 328, "D3D12_BLEND_DESC size");
_Static_assert(sizeof(SdkD3D12Rasterizer) == 44, "D3D12_RASTERIZER_DESC size");
_Static_assert(sizeof(SdkD3D12DepthStencil) == 52, "D3D12_DEPTH_STENCIL_DESC size");
_Static_assert(sizeof(SdkD3D12GraphicsPipelineState) == 656, "D3D12_GRAPHICS_PIPELINE_STATE_DESC size");
DX_LAYOUT(SdkD3D12GraphicsPipelineState, VS, 8);
DX_LAYOUT(SdkD3D12GraphicsPipelineState, PS, 24);
DX_LAYOUT(SdkD3D12GraphicsPipelineState, StreamOutput, 88);
DX_LAYOUT(SdkD3D12GraphicsPipelineState, BlendState.RenderTarget[0], 128);
DX_LAYOUT(SdkD3D12GraphicsPipelineState, SampleMask, 448);
DX_LAYOUT(SdkD3D12GraphicsPipelineState, RasterizerState, 452);
DX_LAYOUT(SdkD3D12GraphicsPipelineState, DepthStencilState, 496);
DX_LAYOUT(SdkD3D12GraphicsPipelineState, InputLayout, 552);
DX_LAYOUT(SdkD3D12GraphicsPipelineState, PrimitiveTopologyType, 572);
DX_LAYOUT(SdkD3D12GraphicsPipelineState, RTVFormats, 580);
DX_LAYOUT(SdkD3D12GraphicsPipelineState, CachedPSO, 632);
DX_LAYOUT(SdkD3D12GraphicsPipelineState, Flags, 648);

/* ---- Direct3D 9 (d3d9types.h) ---- */

typedef struct SdkD3DLockedRect
{
    int Pitch;
    void* pBits;
} SdkD3DLockedRect;

typedef struct SdkD3DSurfaceDesc
{
    unsigned int Format;
    unsigned int Type;
    unsigned int Usage;
    unsigned int Pool;
    unsigned int MultiSampleType;
    unsigned int MultiSampleQuality;
    unsigned int Width;
    unsigned int Height;
} SdkD3DSurfaceDesc;

typedef struct SdkD3DPresentParameters
{
    unsigned int BackBufferWidth;
    unsigned int BackBufferHeight;
    unsigned int BackBufferFormat;
    unsigned int BackBufferCount;
    unsigned int MultiSampleType;
    unsigned int MultiSampleQuality;
    unsigned int SwapEffect;
    void* hDeviceWindow;
    int Windowed;
    int EnableAutoDepthStencil;
    unsigned int AutoDepthStencilFormat;
    unsigned int Flags;
    unsigned int FullScreen_RefreshRateInHz;
    unsigned int PresentationInterval;
} SdkD3DPresentParameters;

_Static_assert(sizeof(SdkD3DLockedRect) == 16, "D3DLOCKED_RECT size");
_Static_assert(sizeof(SdkD3DSurfaceDesc) == 32, "D3DSURFACE_DESC size");
_Static_assert(sizeof(SdkD3DPresentParameters) == 64, "D3DPRESENT_PARAMETERS size");
DX_LAYOUT(SdkD3DLockedRect, pBits, 8);
DX_LAYOUT(SdkD3DSurfaceDesc, Width, 24);
DX_LAYOUT(SdkD3DPresentParameters, hDeviceWindow, 32);
DX_LAYOUT(SdkD3DPresentParameters, Windowed, 40);

/* ---- DirectDraw (ddraw.h) ---- */

typedef struct SdkDDPixelFormat
{
    unsigned int dwSize;
    unsigned int dwFlags;
    unsigned int dwFourCC;
    unsigned int dwRGBBitCount;
    unsigned int dwRBitMask;
    unsigned int dwGBitMask;
    unsigned int dwBBitMask;
    unsigned int dwRGBAlphaBitMask;
} SdkDDPixelFormat;

/* The version 1 DDSURFACEDESC is the same up to ddsCaps, then ends. */
typedef struct SdkDDSurfaceDesc2
{
    unsigned int dwSize;
    unsigned int dwFlags;
    unsigned int dwHeight;
    unsigned int dwWidth;
    int lPitch;
    unsigned int dwBackBufferCount;
    unsigned int dwMipMapCount;
    unsigned int dwAlphaBitDepth;
    unsigned int dwReserved;
    void* lpSurface;
    unsigned int ddckCKDestOverlay[2];
    unsigned int ddckCKDestBlt[2];
    unsigned int ddckCKSrcOverlay[2];
    unsigned int ddckCKSrcBlt[2];
    SdkDDPixelFormat ddpfPixelFormat;
    unsigned int ddsCaps[4];
    unsigned int dwTextureStage;
} SdkDDSurfaceDesc2;
#define SDK_DDSURFACEDESC1_SIZE 120u

/* Only dwFillColor is read; the fields before it are depth and alpha
 * constants, four of them pointer-sized unions. */
typedef struct SdkDDBltFx
{
    unsigned int dwSize;
    unsigned int dwDDFX;
    unsigned int dwROP;
    unsigned int dwUnread0[7];
    void* lpDDSZBufferDest;
    unsigned int dwZSrcConstBitDepth;
    void* lpDDSZBufferSrc;
    unsigned int dwUnread1[4];
    void* lpDDSAlphaDest;
    unsigned int dwAlphaSrcConstBitDepth;
    void* lpDDSAlphaSrc;
    unsigned int dwFillColor; /* union with lpDDSPattern */
    unsigned int dwFillColorHigh;
    unsigned int ddckDestColorkey[2];
    unsigned int ddckSrcColorkey[2];
} SdkDDBltFx;

_Static_assert(sizeof(SdkDDPixelFormat) == 32, "DDPIXELFORMAT size");
_Static_assert(sizeof(SdkDDSurfaceDesc2) == 136, "DDSURFACEDESC2 size");
_Static_assert(sizeof(SdkDDBltFx) == 128, "DDBLTFX size");
DX_LAYOUT(SdkDDSurfaceDesc2, dwHeight, 8);
DX_LAYOUT(SdkDDSurfaceDesc2, dwWidth, 12);
DX_LAYOUT(SdkDDSurfaceDesc2, lPitch, 16);
DX_LAYOUT(SdkDDSurfaceDesc2, lpSurface, 40);
DX_LAYOUT(SdkDDSurfaceDesc2, ddpfPixelFormat, 80);
DX_LAYOUT(SdkDDSurfaceDesc2, ddsCaps, 112);
DX_LAYOUT(SdkDDBltFx, dwFillColor, 104);
