#include "util/build_config.h"

#include "duetos_build_info.h"

/*
 * DuetOS — the commit that this image was built from.
 *
 * The only source that includes the generated header with the git strings: they
 * change with every commit, and each file that sees them is compiled again
 * then. Everybody else calls the functions declared in util/build_config.h.
 * tools/test/test-build-info-contract.py checks this.
 *
 * Context: any, the panic path included. The functions return string literals.
 */

namespace duetos::core
{

const char* BuildGitHash()
{
    return DUETOS_GIT_HASH;
}

const char* BuildGitSubject()
{
    return DUETOS_GIT_SUBJECT;
}

const char* BuildGitBranch()
{
    return DUETOS_GIT_BRANCH;
}

const char* BuildGitHashAndBranch()
{
    return DUETOS_GIT_HASH " " DUETOS_GIT_BRANCH;
}

const char* BuildGitAuthorDate()
{
    return DUETOS_GIT_AUTHOR_DATE;
}

} // namespace duetos::core
