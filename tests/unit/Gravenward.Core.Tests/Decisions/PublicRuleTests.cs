using Gravenward.Core.Decisions;
using static Gravenward.Core.Tests.Decisions.DecisionTest;

namespace Gravenward.Core.Tests.Decisions;

// Section 6.3 step 3 and IDN-7.
public sealed class PublicRuleTests
{
    private const string _policy = """
        version: 1
        issuers:
          - name: idp
            authority: https://idp.example.test/realm
            audiences: [gateway]
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://api:8080
            protocol: http
            rules:
              - id: health
                effect: allow
                methods: [GET]
                path: /api/health
                public: true
              - id: health-again
                effect: allow
                path: /api/health
                public: true
              - id: block-debug
                effect: deny
                path: /api/debug/**
              - id: debug-info
                effect: allow
                path: /api/debug/info
                public: true
              - id: block-status-for-guests
                effect: deny
                path: /api/status
                require: { roles: [Guest] }
              - id: status
                effect: allow
                path: /api/status
                public: true
              - id: debug-staff
                effect: allow
                path: /api/debug/info
                require: { roles: [Staff] }
        """;

    // The authenticator would fail if called, which also shows that a bad token sent to a public rule is ignored.
    [Theory]
    [InlineData("missing_token")]
    [InlineData("invalid_token")]
    [InlineData("expired_token")]
    [InlineData("issuer_unavailable")]
    public async Task PublicAllowNeedsNoToken(string authenticationFailure)
    {
        var authenticator = FakeAuthenticator.Failing(authenticationFailure);

        var decision = await DecideAsync(Engine(_policy), Http("GET", "/api/health"), authenticator);

        AssertAllowed("health", decision);
        Assert.Same(Caller.Anonymous, decision.Caller);
        Assert.Equal("api", decision.Route?.Id);
        Assert.Equal(0, authenticator.Calls);
    }

    [Fact]
    public async Task LaterPublicAllowAppliesWhenTheFirstDoesNotMatch()
    {
        var authenticator = FakeAuthenticator.Failing("missing_token");

        var decision = await DecideAsync(Engine(_policy), Http("HEAD", "/api/health"), authenticator);

        AssertAllowed("health-again", decision);
        Assert.Same(Caller.Anonymous, decision.Caller);
        Assert.Equal(0, authenticator.Calls);
    }

    [Fact]
    public async Task DenyWithoutRequireTurnsOffThePublicAllow()
    {
        var authenticator = FakeAuthenticator.Failing("missing_token");

        var decision = await DecideAsync(Engine(_policy), Http("GET", "/api/debug/info"), authenticator);

        AssertDenied("missing_token", 401, decision);
        Assert.Equal(1, authenticator.Calls);
    }

    [Fact]
    public async Task DenyWithoutRequireStillDeniesAfterTheToken()
    {
        var authenticator = FakeAuthenticator.Returning(User(roles: "Staff"));

        var decision = await DecideAsync(Engine(_policy), Http("GET", "/api/debug/info"), authenticator);

        AssertDenied("explicit_deny", 403, decision);
        Assert.Equal("block-debug", decision.Rule?.Id);
        Assert.Equal(1, authenticator.Calls);
    }

    [Fact]
    public async Task DenyWithRequireDoesNotTurnOffThePublicAllow()
    {
        var authenticator = FakeAuthenticator.Returning(User(roles: "Guest"));

        var decision = await DecideAsync(Engine(_policy), Http("GET", "/api/status"), authenticator);

        AssertAllowed("status", decision);
        Assert.Same(Caller.Anonymous, decision.Caller);
        Assert.Equal(0, authenticator.Calls);
    }

    [Fact]
    public async Task PublicRuleThatDoesNotMatchNeedsAToken()
    {
        var authenticator = FakeAuthenticator.Failing("missing_token");

        var decision = await DecideAsync(Engine(_policy), Http("POST", "/api/other"), authenticator);

        AssertDenied("missing_token", 401, decision);
        Assert.Equal(1, authenticator.Calls);
    }
}
