/* riched32.dll — Legacy RichEdit wrapper; user32 registers the window class. */
typedef long HRESULT;

__declspec(dllexport) int REExtendedRegisterClass(void)
{
    return 1;
}

__declspec(dllexport) HRESULT CreateTextServices(void* punkOuter, void* pITextHost, void** ppUnk)
{
    (void)punkOuter;
    (void)pITextHost;
    if (ppUnk)
        *ppUnk = (void*)0;
    return (HRESULT)0x80004001L; /* E_NOTIMPL */
}
