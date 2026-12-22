using static Gravenward.Core.Tests.Decisions.DecisionTest;

namespace Gravenward.Core.Tests.Decisions;

// Section 6.3 steps 4 to 6: the token check, then POL-2, POL-3, POL-5 and POL-8.
public sealed class RuleEvaluationTests
{
    private const string _policy = """
        version: 1
        issuers:
          - name: idp
            authority: https://idp.example.test/realm
            audiences: [gateway]
          - name: other
            authority: https://other.example.test/realm
            audiences: [gateway]
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://api:8080
            protocol: http
            rules:
              - id: roles-any
                effect: allow
                methods: [GET]
                path: /api/roles
                require: { roles: [Reader, Writer] }
              - id: scopes-any
                effect: allow
                methods: [GET]
                path: /api/scopes
                require: { scopes: [a.read, a.write] }
              - id: client-single
                effect: allow
                path: /api/client-one
                require: { client: app-one }
              - id: client-list
                effect: allow
                path: /api/client-list
                require: { client: [app-one, app-two] }
              - id: issuer-named
                effect: allow
                path: /api/issuer
                require: { issuer: idp }
              - id: all-conditions
                effect: allow
                path: /api/all
                require: { roles: [Reader], scopes: [a.read], client: app-one, issuer: idp }
              - id: overlap-allow
                effect: allow
                path: /api/overlap/**
                require: { roles: [Reader] }
              - id: overlap-deny
                effect: deny
                path: /api/overlap/secret
                require: { roles: [Contractor] }
              - id: deny-everyone
                effect: deny
                path: /api/closed/**
              - id: closed-allow
                effect: allow
                path: /api/closed/**
                require: { roles: [Reader] }
              - id: two-deny-contractor
                effect: deny
                path: /api/two-deny
                require: { roles: [Contractor] }
              - id: two-deny-reader
                effect: deny
                path: /api/two-deny
                require: { roles: [Reader] }
              - id: two-deny-allow
                effect: allow
                path: /api/two-deny
                require: { roles: [Reader] }
              - id: first-allow
                effect: allow
                methods: [GET]
                path: /api/multi
                require: { roles: [Reader] }
              - id: second-allow
                effect: allow
                path: /api/multi
                require: { roles: [Reader] }
              - id: method-only
                effect: allow
                methods: [DELETE]
                path: /api/method
                require: { roles: [Reader] }
              - id: admin-block
                effect: deny
                path: /api/admin/**
              - id: admin-allow
                effect: allow
                path: /api/admin/**
                require: { roles: [Reader] }
          - id: strict
            match:
              path_prefix: /strict
            upstream: http://strict:8080
            protocol: http
            case_sensitive_paths: true
            rules:
              - id: strict-admin-block
                effect: deny
                path: /strict/admin/**
              - id: strict-all
                effect: allow
                path: /strict/**
                require: { roles: [Reader] }
          - id: permits
            match:
              path_prefix: /PermitService.asmx
            upstream: http://permits:8080
            protocol: soap
            rules:
              - id: permits-get
                effect: allow
                soap_operation: [GetPermit]
                require: { roles: [Reader] }
        """;

    [Theory]
    [InlineData("missing_token", 401)]
    [InlineData("invalid_token", 401)]
    [InlineData("expired_token", 401)]
    [InlineData("not_yet_valid", 401)]
    [InlineData("wrong_issuer", 401)]
    [InlineData("wrong_audience", 401)]
    [InlineData("unsupported_algorithm", 401)]
    [InlineData("issuer_unavailable", 503)]
    public async Task TokenFailureKeepsItsReason(string reason, int expectedStatus)
    {
        var authenticator = FakeAuthenticator.Failing(reason);

        var decision = await DecideAsync(Engine(_policy), Http("GET", "/api/roles"), authenticator);

        AssertDenied(reason, expectedStatus, decision);
        Assert.Equal("api", decision.Route?.Id);
        Assert.Null(decision.Rule);
        Assert.Null(decision.Caller);
        Assert.Equal(1, authenticator.Calls);
    }

    // Each row: method, path, caller (roles, scopes, client, issuer), expected reason and rule ID ("" for none).
    [Theory]
    [InlineData("GET", "/api/roles", "Reader", "", "", "idp", "allowed", "roles-any")]
    [InlineData("GET", "/api/roles", "Other Writer", "", "", "idp", "allowed", "roles-any")]
    [InlineData("GET", "/api/roles", "Other", "", "", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/roles", "reader", "", "", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/roles", "", "Reader", "", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/scopes", "", "a.write", "", "idp", "allowed", "scopes-any")]
    [InlineData("GET", "/api/scopes", "", "b.read a.read", "", "idp", "allowed", "scopes-any")]
    [InlineData("GET", "/api/scopes", "", "A.READ", "", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/scopes", "a.read", "", "", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/client-one", "", "", "app-one", "idp", "allowed", "client-single")]
    [InlineData("GET", "/api/client-one", "", "", "app-two", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/client-one", "", "", "", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/client-list", "", "", "app-two", "idp", "allowed", "client-list")]
    [InlineData("GET", "/api/client-list", "", "", "app-three", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/issuer", "", "", "", "idp", "allowed", "issuer-named")]
    [InlineData("GET", "/api/issuer", "", "", "", "other", "no_matching_rule", "")]
    [InlineData("GET", "/api/issuer", "", "", "", "IDP", "no_matching_rule", "")]
    [InlineData("GET", "/api/all", "Reader", "a.read", "app-one", "idp", "allowed", "all-conditions")]
    [InlineData("GET", "/api/all", "", "a.read", "app-one", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/all", "Reader", "", "app-one", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/all", "Reader", "a.read", "", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/all", "Reader", "a.read", "app-one", "other", "no_matching_rule", "")]
    [InlineData("GET", "/api/overlap/secret", "Reader Contractor", "", "", "idp", "explicit_deny", "overlap-deny")]
    [InlineData("GET", "/api/overlap/secret", "Reader", "", "", "idp", "allowed", "overlap-allow")]
    [InlineData("GET", "/api/overlap/public", "Reader Contractor", "", "", "idp", "allowed", "overlap-allow")]
    [InlineData("GET", "/api/closed/x", "Reader", "", "", "idp", "explicit_deny", "deny-everyone")]
    [InlineData("GET", "/api/closed/x", "", "", "", "idp", "explicit_deny", "deny-everyone")]
    [InlineData("GET", "/api/two-deny", "Reader", "", "", "idp", "explicit_deny", "two-deny-reader")]
    [InlineData("GET", "/api/two-deny", "Contractor Reader", "", "", "idp", "explicit_deny", "two-deny-contractor")]
    [InlineData("GET", "/api/multi", "Reader", "", "", "idp", "allowed", "first-allow")]
    [InlineData("POST", "/api/multi", "Reader", "", "", "idp", "allowed", "second-allow")]
    [InlineData("GET", "/api/unlisted", "Reader", "a.read", "app-one", "idp", "no_matching_rule", "")]
    [InlineData("DELETE", "/api/method", "Reader", "", "", "idp", "allowed", "method-only")]
    [InlineData("delete", "/api/method", "Reader", "", "", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/method", "Reader", "", "", "idp", "no_matching_rule", "")]
    [InlineData("GET", "/api/roles/", "Reader", "", "", "idp", "allowed", "roles-any")]
    [InlineData("GET", "/API/ROLES", "Reader", "", "", "idp", "allowed", "roles-any")]
    [InlineData("GET", "/api/admin/x", "Reader", "", "", "idp", "explicit_deny", "admin-block")]
    [InlineData("GET", "/api/Admin/x", "Reader", "", "", "idp", "explicit_deny", "admin-block")]
    [InlineData("GET", "/strict/admin/x", "Reader", "", "", "idp", "explicit_deny", "strict-admin-block")]
    [InlineData("GET", "/strict/Admin/x", "Reader", "", "", "idp", "allowed", "strict-all")]
    public async Task RulesDecide(
        string method,
        string path,
        string roles,
        string scopes,
        string client,
        string issuer,
        string expectedReason,
        string expectedRuleId)
    {
        var caller = User(roles, scopes, client, issuer);
        var authenticator = FakeAuthenticator.Returning(caller);

        var decision = await DecideAsync(Engine(_policy), Http(method, path), authenticator);

        AssertRow(expectedReason, expectedRuleId, decision);
        Assert.Same(caller, decision.Caller);
        Assert.NotNull(decision.Route);
        Assert.Null(decision.Operation);
        Assert.Equal(1, authenticator.Calls);
    }

    [Theory]
    [InlineData("GetPermit", "allowed", "permits-get")]
    [InlineData("getPermit", "no_matching_rule", "")]
    [InlineData("GETPERMIT", "no_matching_rule", "")]
    [InlineData("ListPermits", "no_matching_rule", "")]
    public async Task SoapOperationIsCaseSensitive(string operation, string expectedReason, string expectedRuleId)
    {
        var authenticator = FakeAuthenticator.Returning(User(roles: "Reader"));

        var decision = await DecideSoapAsync(Engine(_policy), authenticator, Operation(operation));

        AssertRow(expectedReason, expectedRuleId, decision);
        Assert.Equal(operation, decision.Operation);
    }
}
