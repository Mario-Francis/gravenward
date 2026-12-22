using Gravenward.Core.Decisions;
using static Gravenward.Core.Tests.Decisions.DecisionTest;

namespace Gravenward.Core.Tests.Decisions;

// POL-10: `gravenward policy test` gives the SOAP operation in DecisionRequest.SoapOperation instead of a body.
public sealed class GivenSoapOperationTests
{
    private const string _policy = """
        version: 1
        routes:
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
              - id: permits-status
                effect: allow
                soap_operation: [GetPermitStatus]
                public: true
          - id: files
            match:
              path_prefix: /files
            upstream: http://files:8080
            protocol: http
            rules:
              - id: files-get
                effect: allow
                methods: [GET]
                public: true
        """;

    // The body would fail if read, and the headers would fail the POL-6 checks: none of them is looked at.
    [Fact]
    public async Task GivenOperationIsUsedAndTheBodyIsNeverRead()
    {
        await using var body = new ThrowingStream();
        var request = new DecisionRequest
        {
            Host = AnyHost,
            Method = "POST",
            Path = SoapPath,
            SoapOperation = "GetPermit",
            ContentType = "application/json",
            ContentTypeLines = 2,
            SoapAction = "DeletePermit",
            SoapActionLines = 2,
            Body = body,
        };

        var decision = await DecideAsync(Engine(_policy), request, FakeAuthenticator.Returning(User(roles: "Reader")));

        AssertAllowed("permits-get", decision);
        Assert.Equal("GetPermit", decision.Operation);
    }

    [Fact]
    public async Task GivenOperationWithoutBodyOrHeadersIsDecided()
    {
        var request = new DecisionRequest { Host = AnyHost, Method = "POST", Path = SoapPath, SoapOperation = "DeletePermit" };

        var decision = await DecideAsync(Engine(_policy), request, FakeAuthenticator.Returning(User(roles: "Reader")));

        AssertDenied("no_matching_rule", 403, decision);
        Assert.Equal("DeletePermit", decision.Operation);
    }

    [Fact]
    public async Task GivenOperationCanMatchAPublicRule()
    {
        var request = new DecisionRequest { Host = AnyHost, Method = "POST", Path = SoapPath, SoapOperation = "GetPermitStatus" };
        var authenticator = FakeAuthenticator.Failing("missing_token");

        var decision = await DecideAsync(Engine(_policy), request, authenticator);

        AssertAllowed("permits-status", decision);
        Assert.Same(Caller.Anonymous, decision.Caller);
        Assert.Equal(0, authenticator.Calls);
    }

    // Operations compare case-sensitively (section 6.2), the given one too.
    [Fact]
    public async Task GivenOperationIsCaseSensitive()
    {
        var request = new DecisionRequest { Host = AnyHost, Method = "POST", Path = SoapPath, SoapOperation = "getpermit" };

        var decision = await DecideAsync(Engine(_policy), request, FakeAuthenticator.Returning(User(roles: "Reader")));

        AssertDenied("no_matching_rule", 403, decision);
    }

    // The non-POST check of POL-6 needs no body, so it still applies.
    [Theory]
    [InlineData("GET")]
    [InlineData("post")]
    public async Task GivenOperationOnANonPostRequestIsInvalid(string method)
    {
        var request = new DecisionRequest { Host = AnyHost, Method = method, Path = SoapPath, SoapOperation = "GetPermit" };
        var authenticator = FakeAuthenticator.Returning(User(roles: "Reader"));

        var decision = await DecideAsync(Engine(_policy), request, authenticator);

        AssertDenied("invalid_soap_request", 400, decision);
        Assert.Equal("permits", decision.Route?.Id);
        Assert.Null(decision.Operation);
        Assert.Equal(0, authenticator.Calls);
    }

    // The path is still checked first (POL-7).
    [Fact]
    public async Task GivenOperationDoesNotSkipThePathCheck()
    {
        var request = new DecisionRequest { Host = AnyHost, Method = "POST", Path = SoapPath + "/a/../b", SoapOperation = "GetPermit" };

        var decision = await DecideAsync(Engine(_policy), request, FakeAuthenticator.Returning(User(roles: "Reader")));

        AssertDenied("path_rejected", 400, decision);
    }

    [Fact]
    public async Task GivenOperationIsIgnoredOnHttpRoutes()
    {
        var request = new DecisionRequest { Host = AnyHost, Method = "GET", Path = "/files/report", SoapOperation = "GetPermit" };

        var decision = await DecideAsync(Engine(_policy), request, FakeAuthenticator.Failing("missing_token"));

        AssertAllowed("files-get", decision);
        Assert.Null(decision.Operation);
    }

    // Without a given operation the body is still read, as in the gateway.
    [Fact]
    public async Task WithoutAGivenOperationTheBodyDecides()
    {
        var decision = await DecideSoapAsync(
            Engine(_policy), FakeAuthenticator.Returning(User(roles: "Reader")), Operation("GetPermit"));

        AssertAllowed("permits-get", decision);
        Assert.Equal("GetPermit", decision.Operation);
    }
}
