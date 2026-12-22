using Gravenward.Core.Policy;
using Gravenward.Gateway.Tokens;
using Microsoft.IdentityModel.Protocols;

namespace Gravenward.Gateway.Tests.Tokens;

// T07: IDN-12 http:// issuer authorities.
public sealed class HttpIssuerTests
{
    private const string _policyWithHttpIssuer = """
        version: 1
        issuers:
          - name: secure
            authority: https://secure.example.test/realms/x
            audiences: [gateway]
          - name: local
            authority: http://127.0.0.1:9/realms/x
            audiences: [gateway]
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://backend:8080
            protocol: http
            rules:
              - id: read
                effect: allow
                methods: [GET]
                require: { scopes: [api.read] }
        """;

    private static readonly GatewayPolicy _policy = PolicyLoader.Parse(_policyWithHttpIssuer, "test-policy.yaml");

    [Fact]
    public void HttpAuthorityWithoutTheSettingStopsStartup()
    {
        var problem = IssuerSecurity.Check(_policy, new GatewaySettings(120, allowHttpIssuers: false));

        Assert.Equal("issuer 'local' authority must use https:// (GRAVENWARD_ALLOW_HTTP_ISSUERS is not true)", problem);
    }

    [Fact]
    public void HttpAuthorityWithTheSettingIsAllowed()
    {
        Assert.Null(IssuerSecurity.Check(_policy, new GatewaySettings(120, allowHttpIssuers: true)));
    }

    [Fact]
    public void HttpsAuthoritiesNeedNoSetting()
    {
        var policy = PolicyLoader.Parse(_policyWithHttpIssuer.Replace("http://127.0.0.1:9", "https://127.0.0.1:9", StringComparison.Ordinal), "p.yaml");

        Assert.Null(IssuerSecurity.Check(policy, new GatewaySettings(120, allowHttpIssuers: false)));
    }

    [Fact]
    public void WarningNamesTheSetting()
    {
        Assert.Equal(
            "warning: GRAVENWARD_ALLOW_HTTP_ISSUERS=true allows http:// issuer authorities; use it only for demos and tests",
            IssuerSecurity.HttpIssuersWarning);
    }

    [Fact]
    public void HttpsAuthorityRequiresHttpsForEveryDocument()
    {
        var secure = Assert.IsType<HttpDocumentRetriever>(IssuerDocumentRetrievers.Http(_policy.Issuers[0]));
        var local = Assert.IsType<HttpDocumentRetriever>(IssuerDocumentRetrievers.Http(_policy.Issuers[1]));

        Assert.True(secure.RequireHttps);
        Assert.False(local.RequireHttps);
    }
}
