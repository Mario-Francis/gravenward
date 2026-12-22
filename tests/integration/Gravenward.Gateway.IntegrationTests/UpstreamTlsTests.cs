using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Testing;

namespace Gravenward.Gateway.IntegrationTests;

// T08: RTE-7, HTTPS to LegacyPermits with a throwaway CA. Only the right CA file works; there is no way to skip the check.
public sealed class UpstreamTlsTests : IAsyncLifetime
{
    private static readonly string[] _otherHostNames = ["permits.test"];

    private readonly TestIdentity _identity = new();
    private TestCertificateFiles? _certificates;
    private TestCertificateFiles? _otherNameCertificates;
    private LegacyPermitsServer? _permits;
    private LegacyPermitsServer? _otherNamePermits;
    private GatewayServer? _gateway;

    private GatewayServer Gateway => _gateway ?? throw new InvalidOperationException("Not started.");

    public async ValueTask InitializeAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _certificates = TestCertificateFiles.CreateForLocalhost();
        _otherNameCertificates = TestCertificateFiles.Create(_otherHostNames, []);
        _permits = await LegacyPermitsServer.StartAsync(_certificates, cancellationToken);
        _otherNamePermits = await LegacyPermitsServer.StartAsync(_otherNameCertificates, cancellationToken);

        // The second server's certificate is for permits.test only, so connecting to it as localhost is a name mismatch.
        var policy = $$"""
            version: 1
            {{TestIdentity.IssuersYaml}}
            routes:
              - id: right-ca
                match: { host: right.example.test, path_prefix: /PermitService.asmx }
                upstream: {{_permits.HttpsAddress()}}
                upstream_ca_file: {{_certificates.AuthorityPath}}
                protocol: soap
                rules:
                  - { id: right-read, effect: allow, soap_operation: [GetPermit], require: { scopes: [permits.read] } }
              - id: no-ca
                match: { host: no-ca.example.test, path_prefix: /PermitService.asmx }
                upstream: {{_permits.HttpsAddress()}}
                protocol: soap
                rules:
                  - { id: no-ca-read, effect: allow, soap_operation: [GetPermit], require: { scopes: [permits.read] } }
              - id: wrong-ca
                match: { host: wrong-ca.example.test, path_prefix: /PermitService.asmx }
                upstream: {{_permits.HttpsAddress()}}
                upstream_ca_file: {{_certificates.OtherAuthorityPath}}
                protocol: soap
                rules:
                  - { id: wrong-ca-read, effect: allow, soap_operation: [GetPermit], require: { scopes: [permits.read] } }
              - id: name-mismatch
                match: { host: mismatch.example.test, path_prefix: /PermitService.asmx }
                upstream: {{_otherNamePermits.HttpsAddress()}}
                upstream_ca_file: {{_otherNameCertificates.AuthorityPath}}
                protocol: soap
                rules:
                  - { id: mismatch-read, effect: allow, soap_operation: [GetPermit], require: { scopes: [permits.read] } }
            """;
        _gateway = await GatewayServer.StartAsync(policy, _identity, cancellationToken);
    }

    public async ValueTask DisposeAsync()
    {
        if (_gateway is not null)
        {
            await _gateway.DisposeAsync();
        }

        if (_otherNamePermits is not null)
        {
            await _otherNamePermits.DisposeAsync();
        }

        if (_permits is not null)
        {
            await _permits.DisposeAsync();
        }

        _otherNameCertificates?.Dispose();
        _certificates?.Dispose();
        _identity.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task RightCaWorks()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Gateway.CreateClient();
        using var request = GetPermit("right.example.test");

        using var response = await client.SendAsync(request, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("P-1001", await response.Content.ReadAsStringAsync(cancellationToken), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("no-ca.example.test")]
    [InlineData("wrong-ca.example.test")]
    [InlineData("mismatch.example.test")]
    public async Task AnyOtherCertificateIsUpstreamError(string host)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = Gateway.CreateClient();
        using var request = GetPermit(host);

        using var response = await client.SendAsync(request, cancellationToken);

        var requestId = await GatewayErrors.AssertAsync(response, HttpStatusCode.BadGateway, "upstream_error", cancellationToken);
        var outcome = await Gateway.Outcomes.WaitForAsync(requestId, cancellationToken);
        Assert.Equal("upstream_error", outcome.Reason);
        Assert.Null(outcome.UpstreamStatus);
    }

    private HttpRequestMessage GetPermit(string host)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/PermitService.asmx", UriKind.Relative))
        {
            Content = new StringContent(
                """<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetPermit xmlns="urn:gravenward:samples:legacy-permits"><PermitId>P-1001</PermitId></GetPermit></soap:Body></soap:Envelope>""",
                Encoding.UTF8,
                "text/xml"),
        };
        request.Headers.Host = host;
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _identity.Token());
        return request;
    }
}
