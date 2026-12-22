using System.Globalization;
using System.Text;
using Gravenward.Gateway.IntegrationTests.Support;

namespace Gravenward.Gateway.IntegrationTests;

// T08, POL-6 (Draft 10): repeated or multi-valued SOAP action headers through the real gateway to LegacyPermits, which
// ignores both headers and acts on the Body alone. Sent raw, because HttpClient joins repeated lines into one.
public sealed class SoapHeaderTests(SamplesFixture samples) : IClassFixture<SamplesFixture>
{
    private const string _soap11 = "http://schemas.xmlsoap.org/soap/envelope/";
    private const string _soap12 = "http://www.w3.org/2003/05/soap-envelope";
    private const string _permitsNamespace = "urn:gravenward:samples:legacy-permits";
    private const string _deleteAction = "\"" + _permitsNamespace + "/DeletePermit\"";
    private const string _getAction = "\"" + _permitsNamespace + "/GetPermit\"";

    // Before Draft 10 the two lines were joined, and the last segment of the joined value matched the Body.
    [Fact]
    public async Task TwoSoapActionLinesAreInvalidSoapRequest()
    {
        var response = await SendAsync(
            Envelope(_soap11),
            "Content-Type: text/xml; charset=utf-8",
            $"SOAPAction: {_deleteAction}",
            $"SOAPAction: {_getAction}");

        await AssertRefusedAsync(response);
    }

    [Fact]
    public async Task TwoContentTypeLinesAreInvalidSoapRequest()
    {
        var response = await SendAsync(
            Envelope(_soap11),
            "Content-Type: text/xml; charset=utf-8",
            "Content-Type: text/xml; charset=utf-8",
            $"SOAPAction: {_getAction}");

        await AssertRefusedAsync(response);
    }

    [Fact]
    public async Task CommaSeparatedSoapActionIsInvalidSoapRequest()
    {
        var response = await SendAsync(
            Envelope(_soap11),
            "Content-Type: text/xml; charset=utf-8",
            $"SOAPAction: {_deleteAction}, {_getAction}");

        await AssertRefusedAsync(response);
    }

    [Fact]
    public async Task TwoActionParametersAreInvalidSoapRequest()
    {
        var response = await SendAsync(
            Envelope(_soap12),
            $"Content-Type: application/soap+xml; charset=utf-8; action={_deleteAction}; action={_getAction}");

        await AssertRefusedAsync(response);
    }

    private async Task<RawResponse> SendAsync(string envelope, params string[] headers)
    {
        var body = Encoding.UTF8.GetBytes(envelope);
        var request = new StringBuilder()
            .Append("POST /PermitService.asmx HTTP/1.1\r\n")
            .Append("Host: permits.example.test\r\n")
            .Append("Authorization: Bearer ").Append(samples.Identity.Token()).Append("\r\n");
        foreach (var header in headers)
        {
            request.Append(header).Append("\r\n");
        }

        request
            .Append("Content-Length: ").Append(body.Length.ToString(CultureInfo.InvariantCulture)).Append("\r\n")
            .Append("Connection: close\r\n\r\n")
            .Append(envelope);

        return await RawHttp.SendAsync(samples.Gateway.MainPort, request.ToString(), TestContext.Current.CancellationToken);
    }

    // The deny comes from the decision, so the older system was never called.
    private async Task AssertRefusedAsync(RawResponse response)
    {
        GatewayErrors.AssertRaw(response, 400, "invalid_soap_request");
        var outcome = await samples.Gateway.Outcomes.WaitForAsync(response.Header("X-Request-Id")!, TestContext.Current.CancellationToken);
        Assert.Equal("invalid_soap_request", outcome.Reason);
        Assert.False(outcome.Decision?.IsAllowed);
        Assert.Equal("permits", outcome.Decision?.Route?.Id);
        Assert.Null(outcome.UpstreamStatus);
    }

    private static string Envelope(string envelopeNamespace) =>
        $"""<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{envelopeNamespace}"><soap:Body><GetPermit xmlns="{_permitsNamespace}"><PermitId>P-1001</PermitId></GetPermit></soap:Body></soap:Envelope>""";
}
