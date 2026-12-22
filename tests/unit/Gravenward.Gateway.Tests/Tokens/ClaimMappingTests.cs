using System.Text.Json.Nodes;
using Gravenward.Gateway.Tests.Support;
using Gravenward.Gateway.Tokens;
using static Gravenward.Gateway.Tests.Support.TokenAssert;

namespace Gravenward.Gateway.Tests.Tokens;

// T07: IDN-6 and section 6.2 claim mapping for Entra and Keycloak token shapes.
public sealed class ClaimMappingTests : IDisposable
{
    private const string _entraTenant = "11111111-2222-3333-4444-555555555555";
    private const string _entraV2Issuer = $"https://login.microsoftonline.com/{_entraTenant}/v2.0";
    private const string _entraV1Issuer = $"https://sts.windows.net/{_entraTenant}/";
    private const string _keycloakIssuer = "https://keycloak.example.test/realms/county";

    private readonly TestKey _key = TestKey.Rsa("k1");

    public void Dispose()
    {
        _key.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task EntraV2UserToken()
    {
        var check = await ValidateAsync(_entraV2Issuer, null, new JsonObject
        {
            ["sub"] = "user-object-sub",
            ["oid"] = "object-id",
            ["azp"] = "portal-client-id",
            ["roles"] = new JsonArray("ContractorPortal", "VendorSupport"),
            ["scp"] = "records.read  permits.write",
            ["ver"] = "2.0",
        });

        Assert.Equal("user-object-sub", check.Subject);
        Assert.Equal("portal-client-id", check.Client);
        Assert.Equal("ContractorPortal,VendorSupport", Join(check.Roles));
        Assert.Equal("records.read,permits.write", Join(check.Scopes));
    }

    [Fact]
    public async Task EntraV2AppToken()
    {
        var check = await ValidateAsync(_entraV2Issuer, null, new JsonObject
        {
            ["sub"] = "app-sub",
            ["azp"] = "sync-app-id",
            ["roles"] = new JsonArray("Permits.Read"),
            ["ver"] = "2.0",
        });

        Assert.Equal("app-sub", check.Subject);
        Assert.Equal("sync-app-id", check.Client);
        Assert.Equal("Permits.Read", Join(check.Roles));
        Assert.Empty(check.Scopes);
    }

    [Fact]
    public async Task EntraV1AppTokenUsesAppid()
    {
        var check = await ValidateAsync(_entraV1Issuer, null, new JsonObject
        {
            ["sub"] = "app-sub",
            ["appid"] = "v1-app-id",
            ["roles"] = new JsonArray("Permits.Read", "Permits.Write"),
            ["ver"] = "1.0",
        });

        Assert.Equal("v1-app-id", check.Client);
        Assert.Equal("Permits.Read,Permits.Write", Join(check.Roles));
        Assert.Empty(check.Scopes);
    }

    [Fact]
    public async Task KeycloakUserToken()
    {
        var check = await ValidateAsync(_keycloakIssuer, null, new JsonObject
        {
            ["sub"] = "f2a1c3d4-user",
            ["azp"] = "permits-portal",
            ["scope"] = "openid profile email",
            ["roles"] = new JsonArray("ContractorPortal"),
            ["realm_access"] = new JsonObject { ["roles"] = new JsonArray("offline_access") },
        });

        Assert.Equal("f2a1c3d4-user", check.Subject);
        Assert.Equal("permits-portal", check.Client);
        Assert.Equal("ContractorPortal", Join(check.Roles));
        Assert.Equal("openid,profile,email", Join(check.Scopes));
    }

    [Fact]
    public async Task KeycloakServiceAccountToken()
    {
        var check = await ValidateAsync(_keycloakIssuer, null, new JsonObject
        {
            ["sub"] = "service-account-sub",
            ["azp"] = "permits-sync-app",
            ["client_id"] = "permits-sync-app",
            ["scope"] = "profile email",
        });

        Assert.Equal("permits-sync-app", check.Client);
        Assert.Empty(check.Roles);
        Assert.Equal("profile,email", Join(check.Scopes));
    }

    [Fact]
    public async Task ScpWinsOverScopeWhenBothArePresent()
    {
        var check = await ValidateAsync(_keycloakIssuer, null, new JsonObject
        {
            ["scp"] = "from-scp",
            ["scope"] = "from-scope",
        });

        Assert.Equal("from-scp", Join(check.Scopes));
    }

    [Fact]
    public async Task ClientIdIsTheLastFallback()
    {
        var check = await ValidateAsync(_keycloakIssuer, null, new JsonObject { ["client_id"] = "fallback-client" });

        Assert.Equal("fallback-client", check.Client);
    }

    [Fact]
    public async Task CustomClaimsBlockIsHonoured()
    {
        const string claims = "{ subject: oid, client: [cid, azp], roles: [groups, roles], scopes: perms }";

        var check = await ValidateAsync(_keycloakIssuer, claims, new JsonObject
        {
            ["sub"] = "ignored-sub",
            ["oid"] = "object-id",
            ["azp"] = "azp-client",
            ["roles"] = new JsonArray("ignored-role"),
            ["groups"] = new JsonArray("g1", "g2"),
            ["perms"] = "p1 p2",
            ["scp"] = "ignored-scope",
        });

        Assert.Equal("object-id", check.Subject);
        Assert.Equal("azp-client", check.Client);
        Assert.Equal("g1,g2", Join(check.Roles));
        Assert.Equal("p1,p2", Join(check.Scopes));
    }

    // The first present claim decides, even when it cannot be used; the next name is not tried. Registered claims
    // such as sub and azp must be strings in a well-formed token, so this uses unregistered ones.
    [Fact]
    public async Task PresentClaimThatIsNotAStringGivesNoValue()
    {
        const string claims = "{ subject: oid, client: [cid, appid] }";

        var check = await ValidateAsync(_keycloakIssuer, claims, new JsonObject
        {
            ["oid"] = 12345,
            ["cid"] = new JsonArray("a"),
            ["appid"] = "not-used",
        });

        Assert.Null(check.Subject);
        Assert.Null(check.Client);
    }

    [Fact]
    public async Task RolesAndScopesKeepOnlyStringsAndIgnoreOtherTypes()
    {
        var check = await ValidateAsync(_keycloakIssuer, null, new JsonObject
        {
            ["roles"] = new JsonArray("a", 1, true, null, "b c"),
            ["scp"] = 42,
            ["scope"] = "not-used",
        });

        Assert.Equal("a,b c", Join(check.Roles));
        Assert.Empty(check.Scopes);
    }

    [Fact]
    public async Task RolesStringIsSplitOnSpaces()
    {
        var check = await ValidateAsync(_keycloakIssuer, null, new JsonObject { ["roles"] = " r1  r2 " });

        Assert.Equal("r1,r2", Join(check.Roles));
    }

    private async Task<TokenCheck> ValidateAsync(string issuer, string? claimsYaml, JsonObject identity)
    {
        var idp = new FakeIdentityProvider("idp", "https://idp.example.test/authority", issuer, _key) { ClaimsYaml = claimsYaml };
        await using var gateway = new TestGateway(idp);
        await gateway.LoadAllAsync();

        var payload = new JsonObject
        {
            ["iss"] = issuer,
            ["aud"] = TestTokens.Audience,
            ["exp"] = gateway.Time.Now.AddMinutes(5).ToUnixTimeSeconds(),
        };
        foreach (var (name, value) in identity)
        {
            payload[name] = value?.DeepClone();
        }

        var check = await gateway.ValidateAsync(TestTokens.Sign(_key, payload));
        Accepted("idp", check);
        return check;
    }
}
