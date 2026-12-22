using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Xml.Linq;
using Gravenward.Testing;

namespace LegacyPermits.Tests;

// The optional HTTPS listener (RTE-7), on the real app with Kestrel and certificates made for each test.
public sealed class HttpsListenerTests
{
    private static readonly string[] _otherHostNames = ["permits.test"];

    [Fact]
    public async Task ClientTrustingTheTestCaGetsPermitOverHttps()
    {
        using var certificates = TestCertificateFiles.CreateForLocalhost();
        await using var server = await LegacyPermitsServer.StartAsync(certificates, TestContext.Current.CancellationToken);
        using var client = TestCertificates.CreateHttpClient(certificates.Authority, server.HttpsAddress());

        var reply = await GetPermitAsync(client);

        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        Assert.Equal("P-1001", reply.Xml.Descendants(Soap.Service + "PermitId").Single().Value);
    }

    [Fact]
    public async Task HttpsWorksOnTheLoopbackAddressToo()
    {
        using var certificates = TestCertificateFiles.CreateForLocalhost();
        await using var server = await LegacyPermitsServer.StartAsync(certificates, TestContext.Current.CancellationToken);
        using var client = TestCertificates.CreateHttpClient(certificates.Authority, server.HttpsAddress("127.0.0.1"));

        var reply = await GetPermitAsync(client);

        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
    }

    [Fact]
    public async Task HttpStillWorksWhenHttpsIsOn()
    {
        using var certificates = TestCertificateFiles.CreateForLocalhost();
        await using var server = await LegacyPermitsServer.StartAsync(certificates, TestContext.Current.CancellationToken);
        using var client = new HttpClient { BaseAddress = server.HttpAddress };

        var reply = await GetPermitAsync(client);

        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        Assert.True(server.HttpsPort.HasValue);
    }

    [Fact]
    public async Task ClientTrustingAnotherCaIsRefused()
    {
        using var certificates = TestCertificateFiles.CreateForLocalhost();
        await using var server = await LegacyPermitsServer.StartAsync(certificates, TestContext.Current.CancellationToken);
        using var client = TestCertificates.CreateHttpClient(certificates.OtherAuthority, server.HttpsAddress());

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => GetPermitAsync(client));

        Assert.Equal(HttpRequestError.SecureConnectionError, exception.HttpRequestError);
    }

    [Fact]
    public async Task ClientWithOnlyTheSystemTrustStoreIsRefused()
    {
        using var certificates = TestCertificateFiles.CreateForLocalhost();
        await using var server = await LegacyPermitsServer.StartAsync(certificates, TestContext.Current.CancellationToken);
        using var client = new HttpClient { BaseAddress = server.HttpsAddress() };

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => GetPermitAsync(client));

        Assert.Equal(HttpRequestError.SecureConnectionError, exception.HttpRequestError);
    }

    [Fact]
    public async Task HostNameMismatchIsRefusedEvenWithTheRightCa()
    {
        using var certificates = TestCertificateFiles.Create(_otherHostNames, []);
        await using var server = await LegacyPermitsServer.StartAsync(certificates, TestContext.Current.CancellationToken);
        using var client = TestCertificates.CreateHttpClient(certificates.Authority, server.HttpsAddress("localhost"));

        var exception = await Assert.ThrowsAsync<HttpRequestException>(() => GetPermitAsync(client));

        Assert.Equal(HttpRequestError.SecureConnectionError, exception.HttpRequestError);
    }

    [Fact]
    public async Task WithoutHttpsVariablesOnlyHttpListens()
    {
        await using var server = await LegacyPermitsServer.StartAsync(null, TestContext.Current.CancellationToken);
        using var client = new HttpClient { BaseAddress = server.HttpAddress };

        var reply = await GetPermitAsync(client);

        Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
        Assert.False(server.HttpsPort.HasValue);
    }

    [Theory]
    [InlineData(PermitsApp.HttpsCertificateVariable, PermitsApp.HttpsKeyVariable)]
    [InlineData(PermitsApp.HttpsKeyVariable, PermitsApp.HttpsCertificateVariable)]
    public async Task OnlyOneOfCertificateAndKeyStopsStartup(string setVariable, string missingVariable)
    {
        using var certificates = TestCertificateFiles.CreateForLocalhost();
        var path = setVariable == PermitsApp.HttpsCertificateVariable ? certificates.CertificatePath : certificates.KeyPath;
        using var stderr = new StringWriter(CultureInfo.InvariantCulture);

        var exitCode = await PermitsApp.RunAsync([], Variables((setVariable, path)), stderr);

        Assert.Equal(1, exitCode);
        Assert.Equal(
            $"legacy-permits: {setVariable} is set but {missingVariable} is not. Set both to turn on HTTPS, or neither.",
            stderr.ToString().TrimEnd());
    }

    [Theory]
    [InlineData("abc")]
    [InlineData("-1")]
    [InlineData("65536")]
    public void InvalidHttpsPortStopsStartup(string port)
    {
        using var certificates = TestCertificateFiles.CreateForLocalhost();
        var environment = Variables(
            (PermitsApp.HttpsCertificateVariable, certificates.CertificatePath),
            (PermitsApp.HttpsKeyVariable, certificates.KeyPath),
            (PermitsApp.HttpsPortVariable, port));

        var exception = Assert.Throws<PermitsStartupException>(() => PermitsApp.Build([], environment));

        Assert.Contains(PermitsApp.HttpsPortVariable, exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void MissingCertificateFileStopsStartup()
    {
        using var certificates = TestCertificateFiles.CreateForLocalhost();
        var environment = Variables(
            (PermitsApp.HttpsCertificateVariable, Path.Combine(certificates.Folder, "absent.pem")),
            (PermitsApp.HttpsKeyVariable, certificates.KeyPath));

        var exception = Assert.Throws<PermitsStartupException>(() => PermitsApp.Build([], environment));

        Assert.StartsWith("could not load the HTTPS certificate", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void KeyThatDoesNotMatchTheCertificateStopsStartup()
    {
        using var certificates = TestCertificateFiles.CreateForLocalhost();
        var environment = Variables(
            (PermitsApp.HttpsCertificateVariable, certificates.AuthorityPath),
            (PermitsApp.HttpsKeyVariable, certificates.KeyPath));

        var exception = Assert.Throws<PermitsStartupException>(() => PermitsApp.Build([], environment));

        Assert.StartsWith("could not load the HTTPS certificate", exception.Message, StringComparison.Ordinal);
    }

    private static Func<string, string?> Variables(params (string Name, string Value)[] variables)
    {
        var lookup = variables.ToDictionary(variable => variable.Name, variable => variable.Value, StringComparer.Ordinal);
        return name => lookup.TryGetValue(name, out var value) ? value : null;
    }

    private static async Task<SoapReply> GetPermitAsync(HttpClient client)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var content = new StringContent(Soap.Envelope11(Soap.GetPermit("P-1001")), Encoding.UTF8);
        content.Headers.ContentType = MediaTypeHeaderValue.Parse(Soap.Soap11ContentType);

        // Disposing the request also disposes its content.
        using var request = new HttpRequestMessage(HttpMethod.Post, Soap.Endpoint) { Content = content };
        using var response = await client.SendAsync(request, cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        return new SoapReply(response.StatusCode, XDocument.Parse(body));
    }

    private sealed record SoapReply(HttpStatusCode StatusCode, XDocument Xml);
}
