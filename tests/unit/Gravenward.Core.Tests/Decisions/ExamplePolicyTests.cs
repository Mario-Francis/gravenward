using Gravenward.Core.Decisions;
using Gravenward.Core.Policy;
using Gravenward.Core.Tests.Policy;
using static Gravenward.Core.Tests.Decisions.DecisionTest;

namespace Gravenward.Core.Tests.Decisions;

// The section 6.1 example policy, end to end.
public sealed class ExamplePolicyTests : IDisposable
{
    private const string _sampleCaPath = "/etc/gravenward/ca/legacy-permits.pem";
    private const string _permitsHost = "permits.example.local";

    private readonly TempFolder _folder = new();
    private readonly DecisionEngine _engine;

    public ExamplePolicyTests()
    {
        var sample = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "example.yaml"));
        var caPath = _folder.WriteTestCaPem("legacy-permits.pem");
        var path = _folder.WriteFile("example.yaml", sample.Replace(_sampleCaPath, caPath, StringComparison.Ordinal));
        _engine = new DecisionEngine(PolicyLoader.Load(path));
    }

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        _folder.Dispose();
    }

    // Each row: SOAP operation, caller (issuer, roles, client), expected reason and rule ID ("" for none).
    [Theory]
    [InlineData("DeletePermit", "keycloak", "VendorSupport", "", "explicit_deny", "no-delete-for-apps")]
    [InlineData("DeletePermit", "entra", "PermitsSupervisor VendorSupport", "", "explicit_deny", "no-delete-for-apps")]
    [InlineData("DeletePermit", "entra", "PermitsSupervisor", "", "allowed", "staff-delete")]
    [InlineData("DeletePermit", "keycloak", "PermitsSupervisor", "", "no_matching_rule", "")]
    [InlineData("GetPermit", "keycloak", "", "permits-sync-app", "allowed", "integration-read")]
    [InlineData("GetPermit", "keycloak", "VendorSupport", "permits-sync-app", "allowed", "vendor-read")]
    [InlineData("SubmitPermit", "entra", "ContractorPortal", "", "allowed", "portal-submit")]
    [InlineData("SubmitPermit", "entra", "VendorSupport", "", "no_matching_rule", "")]
    public async Task PermitsSoap(
        string operation, string issuer, string roles, string client, string expectedReason, string expectedRuleId)
    {
        var authenticator = FakeAuthenticator.Returning(User(roles, client: client, issuer: issuer));

        var decision = await DecideSoapAsync(_engine, authenticator, Operation(operation), host: _permitsHost);

        AssertRow(expectedReason, expectedRuleId, decision);
        Assert.Equal("permits-soap", decision.Route?.Id);
        Assert.Equal(operation, decision.Operation);
    }

    [Fact]
    public async Task HealthNeedsNoToken()
    {
        var authenticator = FakeAuthenticator.Failing("missing_token");

        var decision = await DecideAsync(_engine, Http("GET", "/api/records/health"), authenticator);

        AssertAllowed("health", decision);
        Assert.Same(Caller.Anonymous, decision.Caller);
        Assert.Equal(0, authenticator.Calls);
    }

    [Theory]
    [InlineData("GET", "/api/records/1", "records.read", "allowed", "read-records")]
    [InlineData("GET", "/api/records", "records.read", "allowed", "read-records")]
    [InlineData("POST", "/api/records/1", "records.read", "no_matching_rule", "")]
    [InlineData("GET", "/api/records/1", "records.write", "no_matching_rule", "")]
    public async Task RecordsRest(string method, string path, string scopes, string expectedReason, string expectedRuleId)
    {
        var decision = await DecideAsync(_engine, Http(method, path), FakeAuthenticator.Returning(User(scopes: scopes, issuer: "keycloak")));

        AssertRow(expectedReason, expectedRuleId, decision);
        Assert.Equal("records-rest", decision.Route?.Id);
    }

    [Fact]
    public async Task RecordsWithoutTokenIsMissingToken()
    {
        var decision = await DecideAsync(_engine, Http("GET", "/api/records/1"), FakeAuthenticator.Failing("missing_token"));

        AssertDenied("missing_token", 401, decision);
    }

    [Fact]
    public async Task PermitsHostFallsBackToTheHostlessRoute()
    {
        var decision = await DecideAsync(
            _engine, Http("GET", "/api/records/health", _permitsHost + ":443"), FakeAuthenticator.Failing("missing_token"));

        AssertAllowed("health", decision);
        Assert.Equal("records-rest", decision.Route?.Id);
    }

    [Fact]
    public async Task PermitsRouteNeedsItsHost()
    {
        var decision = await DecideSoapAsync(
            _engine, FakeAuthenticator.Returning(User("VendorSupport", issuer: "keycloak")), Operation("GetPermit"), host: "other.example.local");

        AssertDenied("no_route", 404, decision);
    }
}
