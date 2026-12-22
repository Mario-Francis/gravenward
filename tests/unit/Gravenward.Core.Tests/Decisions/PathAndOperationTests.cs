using Gravenward.Core.Decisions;
using static Gravenward.Core.Tests.Decisions.DecisionTest;
using static Gravenward.Core.Tests.Soap.SoapTestRequest;

namespace Gravenward.Core.Tests.Decisions;

// Section 6.3 step 2: the path check (POL-7) and the SOAP operation (POL-6).
public sealed class PathAndOperationTests
{
    private const string _policy = """
        version: 1
        routes:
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
          - id: legacy
            match:
              path_prefix: /legacy
            upstream: http://legacy:8080
            protocol: http
            allow_tilde_digit: true
            rules:
              - id: legacy-get
                effect: allow
                methods: [GET]
                public: true
          - id: permits
            match:
              path_prefix: /PermitService.asmx
            upstream: http://permits:8080
            protocol: soap
            max_body_mb: 1
            rules:
              - id: permits-get
                effect: allow
                soap_operation: [GetPermit]
                require: { roles: [Reader] }
        """;

    [Theory]
    [InlineData("/files/../admin")]
    [InlineData("/files/./admin")]
    [InlineData("/files/a;x=1/admin")]
    [InlineData("/files/a\\b")]
    [InlineData("/files//admin")]
    [InlineData("/files/admin.")]
    [InlineData("/files/admin ")]
    [InlineData("/files/admin::$DATA")]
    [InlineData("/files/a%2e")]
    [InlineData("/files/a\u0001b")]
    [InlineData("/files/a\uFFFDb")]
    [InlineData("/files/ADMINI~1")]
    [InlineData("/legacy/a/../b")]
    public async Task RejectedPathIsPathRejected(string path)
    {
        var authenticator = FakeAuthenticator.Failing("missing_token");

        var decision = await DecideAsync(Engine(_policy), Http("GET", path), authenticator);

        AssertDenied("path_rejected", 400, decision);
        Assert.NotNull(decision.Route);
        Assert.Null(decision.Rule);
        Assert.Null(decision.Caller);
        Assert.Equal(0, authenticator.Calls);
    }

    // The pipeline's check of the target as received is applied at this step too, so the route is still found first.
    [Fact]
    public async Task RejectedRawTargetOnARouteIsPathRejected()
    {
        var authenticator = FakeAuthenticator.Failing("missing_token");
        var request = new DecisionRequest { Host = AnyHost, Method = "GET", Path = "/files/report", RawPathRejected = true };

        var decision = await DecideAsync(Engine(_policy), request, authenticator);

        AssertDenied("path_rejected", 400, decision);
        Assert.Equal("files", decision.Route?.Id);
        Assert.Equal(0, authenticator.Calls);
    }

    [Fact]
    public async Task RejectedRawTargetWithNoRouteIsNoRoute()
    {
        var request = new DecisionRequest { Host = AnyHost, Method = "GET", Path = "/nowhere", RawPathRejected = true };

        var decision = await DecideAsync(Engine(_policy), request, FakeAuthenticator.Failing("missing_token"));

        AssertDenied("no_route", 404, decision);
        Assert.Null(decision.Route);
    }

    [Fact]
    public async Task RejectedRawTargetWithAnInvalidHostIsInvalidHost()
    {
        var request = new DecisionRequest { Host = "files..example.test", Method = "GET", Path = "/files/report", RawPathRejected = true };

        var decision = await DecideAsync(Engine(_policy), request, FakeAuthenticator.Failing("missing_token"));

        AssertDenied("invalid_host", 400, decision);
        Assert.Null(decision.Route);
    }

    [Fact]
    public async Task ShortNameIsAllowedWhenTheRouteAllowsIt()
    {
        var decision = await DecideAsync(Engine(_policy), Http("GET", "/legacy/ADMINI~1"), FakeAuthenticator.Failing("missing_token"));

        AssertAllowed("legacy-get", decision);
        Assert.Equal("legacy", decision.Route?.Id);
    }

    [Theory]
    [InlineData("get", "invalid_soap_request", 400)]
    [InlineData("multipart", "invalid_soap_request", 400)]
    [InlineData("soap12-as-text-xml", "invalid_soap_request", 400)]
    [InlineData("not-well-formed", "invalid_xml", 400)]
    [InlineData("dtd", "invalid_xml", 400)]
    [InlineData("empty-body", "soap_operation_unknown", 403)]
    [InlineData("two-children", "soap_operation_unknown", 403)]
    [InlineData("action-mismatch", "soap_action_mismatch", 403)]
    [InlineData("too-large", "body_too_large", 413)]
    public async Task SoapErrorsPassThrough(string kind, string expectedReason, int expectedStatus)
    {
        var method = kind == "get" ? "GET" : "POST";
        var contentType = kind == "multipart" ? "multipart/related; type=\"text/xml\"" : Soap11ContentType;
        string? soapAction = kind == "action-mismatch" ? "\"urn:permits/DeletePermit\"" : null;
        var xml = kind switch
        {
            "get" or "multipart" or "action-mismatch" => Envelope11(GetPermit),
            "soap12-as-text-xml" => Envelope12(GetPermit),
            "not-well-formed" => Envelope11(GetPermit)[..^5],
            "dtd" => "<!DOCTYPE x [<!ENTITY e \"e\">]>" + RawEnvelope11("<soap:Body>" + GetPermit + "</soap:Body>"),
            "empty-body" => Envelope11(string.Empty),
            "two-children" => Envelope11(GetPermit + DeletePermit),
            "too-large" => Envelope11("<m:GetPermit xmlns:m=\"urn:permits\">" + new string('a', 1_100_000) + "</m:GetPermit>"),
            _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null),
        };
        var authenticator = FakeAuthenticator.Returning(User(roles: "Reader"));

        var decision = await DecideSoapAsync(Engine(_policy), authenticator, xml, soapAction, method, contentType);

        AssertDenied(expectedReason, expectedStatus, decision);
        Assert.Equal("permits", decision.Route?.Id);
        Assert.Null(decision.Operation);
        Assert.Null(decision.Rule);
        Assert.Null(decision.Caller);
        Assert.Equal(0, authenticator.Calls);
    }

    [Fact]
    public async Task SoapOperationIsRecorded()
    {
        var decision = await DecideSoapAsync(
            Engine(_policy), FakeAuthenticator.Returning(User(roles: "Reader")), Envelope11(GetPermit), soapAction: "urn:permits/GetPermit");

        AssertAllowed("permits-get", decision);
        Assert.Equal("GetPermit", decision.Operation);
    }

    [Fact]
    public async Task HttpRouteHasNoOperation()
    {
        var decision = await DecideAsync(Engine(_policy), Http("GET", "/files/report"), FakeAuthenticator.Failing("missing_token"));

        AssertAllowed("files-get", decision);
        Assert.Null(decision.Operation);
    }

    [Fact]
    public async Task MissingBodyOnSoapRouteIsReadAsEmpty()
    {
        var request = new DecisionRequest
        {
            Host = AnyHost,
            Method = "POST",
            Path = SoapPath,
            ContentType = Soap11ContentType,
            Body = null,
        };

        var decision = await DecideAsync(Engine(_policy), request, FakeAuthenticator.Returning(User(roles: "Reader")));

        AssertDenied("invalid_xml", 400, decision);
        Assert.Null(decision.Operation);
    }

    [Fact]
    public async Task HttpRouteNeverReadsTheBody()
    {
        await using var body = new ThrowingStream();
        var request = new DecisionRequest { Host = AnyHost, Method = "GET", Path = "/files/report", Body = body };

        var decision = await DecideAsync(Engine(_policy), request, FakeAuthenticator.Failing("missing_token"));

        AssertAllowed("files-get", decision);
    }

    // The path is checked before the body is read, so a body that would fail is never touched.
    [Fact]
    public async Task RejectedPathOnSoapRouteIsCheckedBeforeTheBody()
    {
        await using var body = new ThrowingStream();
        var request = new DecisionRequest
        {
            Host = AnyHost,
            Method = "POST",
            Path = SoapPath + "/a/../b",
            ContentType = Soap11ContentType,
            Body = body,
        };
        var authenticator = FakeAuthenticator.Returning(User(roles: "Reader"));

        var decision = await DecideAsync(Engine(_policy), request, authenticator);

        AssertDenied("path_rejected", 400, decision);
        Assert.Equal("permits", decision.Route?.Id);
        Assert.Equal(0, authenticator.Calls);
    }
}
