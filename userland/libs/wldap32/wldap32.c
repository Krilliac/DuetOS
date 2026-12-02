/*
 * userland/libs/wldap32/wldap32.c — DuetOS LDAP client stub DLL (wldap32.dll).
 *
 * Exports the canonical Windows WLDAP32 ordinals imported by Unreal Engine 3 /
 * VNGame.exe (@22, @26, @27, @30, @32, @33, @35, @41, @46, @50, @60, @79,
 * @143, @200, @211, @301) with safe fail-closed LDAP_SERVER_DOWN semantics.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x103C0000).
 */

typedef unsigned int ULONG;
typedef int INT;

#ifndef NULL
#define NULL ((void*)0)
#endif

#define LDAP_SUCCESS 0x00u
#define LDAP_SERVER_DOWN 0x51u

__declspec(dllexport) char* ldap_err2string(ULONG err)
{
    (void)err;
    static char kMsg[] = "LDAP unavailable";
    return kMsg;
}

__declspec(dllexport) void* ldap_first_entry(void* ld, void* res)
{
    (void)ld;
    (void)res;
    return NULL;
}

__declspec(dllexport) void* ldap_next_entry(void* ld, void* entry)
{
    (void)ld;
    (void)entry;
    return NULL;
}

__declspec(dllexport) char* ldap_get_dn(void* ld, void* entry)
{
    (void)ld;
    (void)entry;
    return NULL;
}

__declspec(dllexport) char* ldap_first_attribute(void* ld, void* entry, void** ptr)
{
    (void)ld;
    (void)entry;
    if (ptr)
        *ptr = NULL;
    return NULL;
}

__declspec(dllexport) char* ldap_next_attribute(void* ld, void* entry, void* ptr)
{
    (void)ld;
    (void)entry;
    (void)ptr;
    return NULL;
}

__declspec(dllexport) void** ldap_get_values_len(void* ld, void* entry, const char* attr)
{
    (void)ld;
    (void)entry;
    (void)attr;
    return NULL;
}

__declspec(dllexport) ULONG ldap_msgfree(void* res)
{
    (void)res;
    return LDAP_SUCCESS;
}

__declspec(dllexport) ULONG ldap_unbind_s(void* ld)
{
    (void)ld;
    return LDAP_SUCCESS;
}

__declspec(dllexport) ULONG ldap_search_s(void* ld, const char* base, ULONG scope, const char* filter, char** attrs,
                                          ULONG attrsonly, void** res)
{
    (void)ld;
    (void)base;
    (void)scope;
    (void)filter;
    (void)attrs;
    (void)attrsonly;
    if (res)
        *res = NULL;
    return LDAP_SERVER_DOWN;
}

__declspec(dllexport) ULONG ldap_simple_bind_s(void* ld, const char* dn, const char* passwd)
{
    (void)ld;
    (void)dn;
    (void)passwd;
    return LDAP_SERVER_DOWN;
}

__declspec(dllexport) ULONG ldap_value_free_len(void** vals)
{
    (void)vals;
    return LDAP_SUCCESS;
}

__declspec(dllexport) void* ldap_init(const char* host, ULONG port)
{
    (void)host;
    (void)port;
    return NULL;
}

__declspec(dllexport) void ldap_memfree(void* block)
{
    (void)block;
}

__declspec(dllexport) ULONG ldap_set_option(void* ld, INT option, const void* invalue)
{
    (void)ld;
    (void)option;
    (void)invalue;
    return LDAP_SUCCESS;
}

__declspec(dllexport) void ber_free(void* ber, INT freebuf)
{
    (void)ber;
    (void)freebuf;
}
