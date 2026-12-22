// SetEntriesInAcl must carry entries it does not change over whole. The old
// ACL may hold object ACEs (GUIDs between the mask and the SID) and callback
// ACEs (condition data behind the SID); re-encoding those as "mask + SID"
// drops or truncates them while the call reports success.

#include "host_test_helper.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "../../userland/libs/common/duet_security_acl.h"

namespace
{

void* SecAlloc(size_t bytes)
{
    return std::malloc(bytes != 0 ? bytes : 1);
}

void SecFree(void* p)
{
    std::free(p);
}

const DuetSecOps kOps = {&SecAlloc, &SecFree, nullptr};

using Bytes = std::vector<uint8_t>;

Bytes Sid(const char* alias)
{
    uint8_t sid[DUET_SID_MAX_BYTES] = {};
    uint32_t len = 0;
    EXPECT_TRUE(duet_sec_sid_from_alias_a(alias, 2, sid, &len));
    return Bytes(sid, sid + len);
}

void Put32(Bytes& b, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

// Header + the given body, AceSize filled in.
Bytes Ace(uint8_t type, const Bytes& body)
{
    const size_t size = 4 + body.size();
    Bytes ace = {type, 0, static_cast<uint8_t>(size), static_cast<uint8_t>(size >> 8)};
    ace.insert(ace.end(), body.begin(), body.end());
    return ace;
}

Bytes MaskSidAce(uint8_t type, uint32_t mask, const Bytes& sid, const Bytes& trailer = {})
{
    Bytes body;
    Put32(body, mask);
    body.insert(body.end(), sid.begin(), sid.end());
    body.insert(body.end(), trailer.begin(), trailer.end());
    return Ace(type, body);
}

// flags bit 0: ObjectType GUID present, bit 1: InheritedObjectType present.
Bytes ObjectAce(uint8_t type, uint32_t mask, uint32_t flags, const Bytes& sid)
{
    Bytes body;
    Put32(body, mask);
    Put32(body, flags);
    for (uint32_t bit = 1; bit <= 2; bit <<= 1)
        if ((flags & bit) != 0)
            body.insert(body.end(), 16, static_cast<uint8_t>(0xA0 + bit));
    body.insert(body.end(), sid.begin(), sid.end());
    return Ace(type, body);
}

// An ACL in a heap block of exactly its size, so ASan sees any read past it.
struct Acl
{
    uint8_t* bytes;
    explicit Acl(const std::vector<Bytes>& aces)
    {
        size_t total = 8;
        for (const Bytes& a : aces)
            total += a.size();
        bytes = static_cast<uint8_t*>(std::malloc(total));
        const uint8_t header[8] = {
            4, 0, static_cast<uint8_t>(total), static_cast<uint8_t>(total >> 8), static_cast<uint8_t>(aces.size()), 0,
            0, 0};
        std::memcpy(bytes, header, sizeof(header));
        size_t off = 8;
        for (const Bytes& a : aces)
        {
            std::memcpy(bytes + off, a.data(), a.size());
            off += a.size();
        }
    }
    ~Acl() { std::free(bytes); }
    Acl(const Acl&) = delete;
    Acl& operator=(const Acl&) = delete;
};

// Apply one entry and return the resulting ACEs, one byte string each.
std::vector<Bytes> Apply(const Acl& old_acl, uint32_t mode, const Bytes& sid, uint32_t* revision = nullptr)
{
    DuetExplicitAccessA ea = {};
    ea.grfAccessPermissions = 0x1u;
    ea.grfAccessMode = mode;
    ea.Trustee.TrusteeForm = DUET_TRUSTEE_IS_SID;
    ea.Trustee.ptstrName = reinterpret_cast<char*>(const_cast<uint8_t*>(sid.data()));

    void* out = nullptr;
    EXPECT_EQ(duet_sec_set_entries_in_acl_common(1, &ea, 0, old_acl.bytes, &out, &kOps), DUET_ERR_SUCCESS);
    std::vector<Bytes> aces;
    if (out == nullptr)
        return aces;
    EXPECT_TRUE(duet_sec_acl_is_valid(out));
    const uint8_t* b = static_cast<const uint8_t*>(out);
    if (revision != nullptr)
        *revision = b[0];
    for (uint32_t i = 0; i < duet_sec_rd16(b + 4); ++i)
    {
        void* ace = nullptr;
        EXPECT_TRUE(duet_sec_acl_get_ace(out, i, &ace));
        const uint8_t* a = static_cast<const uint8_t*>(ace);
        aces.emplace_back(a, a + duet_sec_rd16(a + 2));
    }
    SecFree(out);
    return aces;
}

void ObjectAndCallbackAcesSurviveWhole()
{
    const Bytes everyone = Sid("WD");
    const Bytes users = Sid("BU");
    const Bytes system = Sid("SY");

    const Bytes denied_object = ObjectAce(6, 0x2u, 3, everyone);
    const Bytes allowed = MaskSidAce(DUET_ACCESS_ALLOWED_ACE_TYPE, 0x1u, users);
    const Bytes callback = MaskSidAce(9, 0x4u, users, {'a', 'r', 't', 'x', 1, 2, 3, 4});
    const Acl old_acl({denied_object, callback, allowed});

    uint32_t revision = 0;
    const std::vector<Bytes> aces = Apply(old_acl, DUET_GRANT_ACCESS, system, &revision);
    EXPECT_EQ(aces.size(), static_cast<size_t>(4));
    if (aces.size() != 4)
        return;
    EXPECT_TRUE(aces[0] == denied_object); // a deny entry sorts first
    EXPECT_TRUE(aces[1] == callback);
    EXPECT_TRUE(aces[2] == allowed);
    EXPECT_EQ(revision, 4u);
}

// AceSize may exceed what mask and SID need; an ACE that stays keeps those
// bytes too.
void PlainAceKeepsItsTrailingBytes()
{
    const Bytes users = Sid("BU");
    const Bytes padded = MaskSidAce(DUET_ACCESS_ALLOWED_ACE_TYPE, 0x1u, users, {1, 2, 3, 4});
    const Acl old_acl({padded});

    const std::vector<Bytes> aces = Apply(old_acl, DUET_GRANT_ACCESS, Sid("SY"));
    EXPECT_EQ(aces.size(), static_cast<size_t>(2));
    if (aces.size() == 2)
        EXPECT_TRUE(aces[0] == padded);
}

void SetAndRevokeFindTheSidOfAnObjectAce()
{
    const Bytes everyone = Sid("WD");
    const Bytes users = Sid("BU");
    for (uint32_t flags = 0; flags <= 3; ++flags)
    {
        const Acl old_acl({ObjectAce(5, 0x2u, flags, users), ObjectAce(5, 0x2u, flags, everyone)});

        const std::vector<Bytes> revoked = Apply(old_acl, DUET_REVOKE_ACCESS, users);
        EXPECT_EQ(revoked.size(), static_cast<size_t>(1));
        if (revoked.size() == 1)
            EXPECT_TRUE(revoked[0] == ObjectAce(5, 0x2u, flags, everyone));

        const std::vector<Bytes> set = Apply(old_acl, DUET_SET_ACCESS, users);
        EXPECT_EQ(set.size(), static_cast<size_t>(2));
    }
}

void ShortAceAtTheEndStaysInBounds()
{
    // 8 bytes: a header and a mask, no room for a SID at offset 8.
    Bytes tiny;
    Put32(tiny, 0x2u);
    const Bytes short_ace = Ace(5, tiny);
    const Acl old_acl({short_ace});

    const std::vector<Bytes> aces = Apply(old_acl, DUET_REVOKE_ACCESS, Sid("BU"));
    EXPECT_EQ(aces.size(), static_cast<size_t>(1));
    if (aces.size() == 1)
        EXPECT_TRUE(aces[0] == short_ace);
}

} // namespace

int main()
{
    ObjectAndCallbackAcesSurviveWhole();
    PlainAceKeepsItsTrailingBytes();
    SetAndRevokeFindTheSidOfAnObjectAce();
    ShortAceAtTheEndStaysInBounds();
    return ::duetos_host_test::finish_main("acl_set_entries");
}
