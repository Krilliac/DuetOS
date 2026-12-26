// msiexec.exe's command line, compiled from its source against stub imports:
// what it hands to msi.dll must be what the user typed.

#include <string>

#include "host_test_helper.h"

#define __declspec(x)
#include "../../userland/apps/msiexec/msiexec.c"
#undef __declspec

namespace
{

struct Exit
{
    unsigned code;
};

std::string g_command, g_installed, g_properties, g_configured;

} // namespace

const char* GetCommandLineA(void)
{
    return g_command.c_str();
}
HANDLE GetStdHandle(DWORD)
{
    return nullptr;
}
BOOL WriteFile(HANDLE, const void*, DWORD len, DWORD* done, void*)
{
    *done = len;
    return 1;
}
void ExitProcess(UINT code)
{
    throw Exit{code};
}
UINT MsiInstallProductA(const char* path, const char* properties)
{
    g_installed = path;
    g_properties = properties;
    return 0;
}
UINT MsiConfigureProductA(const char* product, int, int)
{
    g_configured = product;
    return 0;
}

namespace
{

unsigned Run(const std::string& arguments)
{
    g_command = "msiexec.exe " + arguments;
    g_installed.clear();
    g_properties.clear();
    g_configured.clear();
    try
    {
        mainCRTStartup();
    }
    catch (const Exit& e)
    {
        return e.code;
    }
    return ~0u;
}

} // namespace

int main()
{
    EXPECT_EQ(Run("/i \"X:\\My Files\\a.msi\" /qn"), 0u);
    EXPECT_EQ(g_installed, std::string("X:\\My Files\\a.msi"));
    EXPECT_EQ(g_properties, std::string());
    EXPECT_EQ(Run("/x a.msi"), 0u);
    EXPECT_EQ(g_properties, std::string("REMOVE=ALL"));
    EXPECT_EQ(Run("/x {code}"), 0u);
    EXPECT_EQ(g_configured, std::string("{code}"));
    EXPECT_EQ(Run("/i"), 1639u);
    EXPECT_EQ(Run("/i a.msi SOMETHING=1"), 1639u);

    // 259 characters fit. A longer path must not be cut to another file's name.
    const std::string fits(259, 'p');
    EXPECT_EQ(Run("/i " + fits), 0u);
    EXPECT_EQ(g_installed, fits);
    EXPECT_EQ(Run("/i " + fits + ".msi"), 1639u);
    EXPECT_EQ(g_installed, std::string());
    EXPECT_EQ(Run("/x " + fits + "\\other.msi"), 1639u);
    EXPECT_EQ(g_installed, std::string());
    return ::duetos_host_test::finish_main("msiexec_cmdline");
}
