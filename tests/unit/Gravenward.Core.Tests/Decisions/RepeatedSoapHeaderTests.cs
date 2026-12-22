using System.Text;
using Gravenward.Core.Decisions;
using static Gravenward.Core.Tests.Decisions.DecisionTest;
using static Gravenward.Core.Tests.Soap.SoapTestRequest;

namespace Gravenward.Core.Tests.Decisions;

// POL-6 (Draft 10): more than one SOAPAction or Content-Type line on a SOAP route. The pipeline counts the lines; the
// engine refuses them at the SOAP step, before the body is read.
public sealed class RepeatedSoapHeaderTests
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
              - id: files-post
                effect: allow
                methods: [POST]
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
    [InlineData(2, 1)]
    [InlineData(1, 2)]
    [InlineData(3, 0)]
    [InlineData(0, 2)]
    public async Task MoreThanOneLineOnASoapRouteIsInvalidSoapRequest(int soapActionLines, int contentTypeLines)
    {
        await using var body = new ThrowingStream();
        var request = new DecisionRequest
        {
            Host = AnyHost,
            Method = "POST",
            Path = SoapPath,
            ContentType = Soap11ContentType,
            ContentTypeLines = contentTypeLines,
            SoapAction = "\"urn:permits/GetPermit\"",
            SoapActionLines = soapActionLines,
            Body = body,
        };
        var authenticator = FakeAuthenticator.Returning(User(roles: "Reader"));

        var decision = await DecideAsync(Engine(_policy), request, authenticator);

        AssertDenied("invalid_soap_request", 400, decision);
        Assert.Equal("permits", decision.Route?.Id);
        Assert.Null(decision.Operation);
        Assert.Equal(0, authenticator.Calls);
    }

    [Fact]
    public async Task OneLineOfEachIsRead()
    {
        await using var body = new MemoryStream(Encoding.UTF8.GetBytes(Envelope11(GetPermit)));
        var request = new DecisionRequest
        {
            Host = AnyHost,
            Method = "POST",
            Path = SoapPath,
            ContentType = Soap11ContentType,
            ContentTypeLines = 1,
            SoapAction = "\"urn:permits/GetPermit\"",
            SoapActionLines = 1,
            Body = body,
        };

        var decision = await DecideAsync(Engine(_policy), request, FakeAuthenticator.Returning(User(roles: "Reader")));

        AssertAllowed("permits-get", decision);
        Assert.Equal("GetPermit", decision.Operation);
    }

    [Fact]
    public async Task HttpRouteIgnoresRepeatedLines()
    {
        await using var body = new ThrowingStream();
        var request = new DecisionRequest
        {
            Host = AnyHost,
            Method = "POST",
            Path = "/files/upload",
            ContentType = "text/xml, application/json",
            ContentTypeLines = 2,
            SoapAction = "\"urn:x/DeletePermit\", \"urn:x/GetPermit\"",
            SoapActionLines = 2,
            Body = body,
        };

        var decision = await DecideAsync(Engine(_policy), request, FakeAuthenticator.Returning(User(roles: "Reader")));

        AssertAllowed("files-post", decision);
        Assert.Null(decision.Operation);
    }
}
