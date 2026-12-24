using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gravenward.ComposeTests.Support;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.SecurityTests;

namespace Gravenward.ComposeTests;

// T20, TST-6 against the Compose stack: a smoke subset of the security cases with the real image, Keycloak's real
// keys and LegacyPermits over HTTPS. The in-process suite, tests/integration/Gravenward.SecurityTests, has every case;
// docs/security-tests.md lists both. Each token attack starts from a real token of the demo realm.
public sealed class SecuritySmokeTests
{
    private const string _record = "/api/records/R-2001";
    private const string _soap11 = "http://schemas.xmlsoap.org/soap/envelope/";
    private const string _soap12 = "http://www.w3.org/2003/05/soap-envelope";
    private const string _wsa = "http://www.w3.org/2005/08/addressing";

    [Fact]
    [SecurityCase("TOK-1")]
    public async Task RealTokenWithAlgNoneIsUnsupportedAlgorithm()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var real = await Realm.ClientTokenAsync(stack, Realm.ReaderClient, cancellationToken);
        var forged = Encode("""{"alg":"none","typ":"JWT"}""") + "." + real.Split('.')[1] + ".";

        await AssertRefusedAsync(stack, forged, "unsupported_algorithm");
        await AssertAllowedAsync(stack, real);
    }

    // The attacker's HMAC secret is the realm's own published key that signed the real token, as DER
    // SubjectPublicKeyInfo.
    [Fact]
    [SecurityCase("TOK-2")]
    public async Task RealTokenSignedHs256WithTheJwksKeyIsUnsupportedAlgorithm()
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var real = await Realm.ClientTokenAsync(stack, Realm.ReaderClient, cancellationToken);
        var kid = KeyId(real);
        var publicKey = await SigningKeyAsync(stack, kid, cancellationToken);
        var signingInput = Encode($$"""{"alg":"HS256","typ":"JWT","kid":"{{kid}}"}""") + "." + real.Split('.')[1];
        var signature = HMACSHA256.HashData(publicKey, Encoding.ASCII.GetBytes(signingInput));
        var forged = signingInput + "." + Base64Url(signature);

        await AssertRefusedAsync(stack, forged, "unsupported_algorithm");
        await AssertAllowedAsync(stack, real);
    }

    // Kestrel turns the first into /api/records/R-2001 before the gateway sees the path; the gateway checks the raw
    // target. The second holds U+FF0F, which a best-fit conversion turns into '/' (Draft 28).
    [Theory]
    [SecurityCase("P7-02")]
    [SecurityCase("P7-22")]
    [InlineData("/api/records/x/%2e%2e/R-2001")]
    [InlineData("/api/records/x%EF%BC%8F..%EF%BC%8FR-2001")]
    public async Task PathAliasIsPathRejected(string target)
    {
        var stack = await ComposeStack.RequireAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var token = await Realm.ClientTokenAsync(stack, Realm.ReaderClient, cancellationToken);

        var response = await RawHttp.SendAsync(
            stack.Gateway.Port,
            $"GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n",
            cancellationToken);

        GatewayErrors.AssertRaw(response, 400, "path_rejected");
        await AssertAllowedAsync(stack, token);
    }

    // The SOAP checks come before the token check (section 6.3), so these need no token.
    [Fact]
    [SecurityCase("P6-05")]
    public async Task ExternalEntityIsInvalidXml()
    {
        var stack = await ComposeStack.RequireAsync();
        var envelope = """<?xml version="1.0" encoding="utf-8"?>"""
            + """<!DOCTYPE s:Envelope [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>"""
            + $"""<s:Envelope xmlns:s="{_soap11}"><s:Body>"""
            + $"""<GetPermit xmlns="{PermitsSoap.ServiceNamespace}"><PermitId>&xxe;</PermitId></GetPermit>"""
            + "</s:Body></s:Envelope>";

        await AssertSoapRefusedAsync(
            stack, envelope, "text/xml; charset=utf-8", "\"\"", HttpStatusCode.BadRequest, "invalid_xml");
    }

    [Fact]
    [SecurityCase("P6-20")]
    public async Task WsaActionForAnotherOperationIsSoapActionMismatch()
    {
        var stack = await ComposeStack.RequireAsync();
        var envelope = $"""<s:Envelope xmlns:s="{_soap11}"><s:Header>"""
            + $"""<a:Action xmlns:a="{_wsa}">{PermitsSoap.ServiceNamespace}/DeletePermit</a:Action></s:Header>"""
            + $"""<s:Body>{PermitsSoap.GetPermitStatus("P-1001")}</s:Body></s:Envelope>""";

        await AssertSoapRefusedAsync(
            stack, envelope, "text/xml; charset=utf-8", "\"\"", HttpStatusCode.Forbidden, "soap_action_mismatch");
    }

    [Fact]
    [SecurityCase("P6-02")]
    public async Task Soap12ActionForAnotherOperationIsSoapActionMismatch()
    {
        var stack = await ComposeStack.RequireAsync();
        var envelope = $"""<s:Envelope xmlns:s="{_soap12}"><s:Body>"""
            + $"""{PermitsSoap.GetPermitStatus("P-1001")}</s:Body></s:Envelope>""";
        var contentType =
            $"application/soap+xml; charset=utf-8; action=\"{PermitsSoap.ServiceNamespace}/DeletePermit\"";

        await AssertSoapRefusedAsync(
            stack, envelope, contentType, soapAction: null, HttpStatusCode.Forbidden, "soap_action_mismatch");
    }

    private static async Task AssertRefusedAsync(ComposeStack stack, string token, string reason)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = ComposeStack.Client(stack.Gateway);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_record, UriKind.Relative));
        request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);

        using var response = await client.SendAsync(request, cancellationToken);

        await GatewayErrors.AssertAsync(response, HttpStatusCode.Unauthorized, reason, cancellationToken);
    }

    // The positive control: the real token reads the record.
    private static async Task AssertAllowedAsync(ComposeStack stack, string token)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = ComposeStack.Client(stack.Gateway);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_record, UriKind.Relative));
        request.Headers.Authorization = Realm.Bearer(token);

        using var response = await client.SendAsync(request, cancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static async Task AssertSoapRefusedAsync(
        ComposeStack stack,
        string envelope,
        string contentType,
        string? soapAction,
        HttpStatusCode status,
        string reason)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using var client = ComposeStack.Client(stack.Gateway);
        var content = new StringContent(envelope, Encoding.UTF8);
        content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
        using var request = new HttpRequestMessage(HttpMethod.Post, PermitsSoap.Endpoint) { Content = content };
        if (soapAction is not null)
        {
            request.Headers.TryAddWithoutValidation("SOAPAction", soapAction);
        }

        using var response = await client.SendAsync(request, cancellationToken);

        await GatewayErrors.AssertAsync(response, status, reason, cancellationToken);
    }

    // The kid in the header of a token the realm signed.
    private static string KeyId(string token)
    {
        using var header = JsonDocument.Parse(FromBase64Url(token.Split('.')[0]));
        return header.RootElement.GetProperty("kid").GetString()
            ?? throw new InvalidOperationException("The realm's token has no kid.");
    }

    // The realm's RSA key with that kid from its JWKS, as Keycloak publishes it to anyone; the realm may publish
    // others (an encryption key, a key being rotated in or out).
    private static async Task<byte[]> SigningKeyAsync(
        ComposeStack stack, string kid, CancellationToken cancellationToken)
    {
        using var client = ComposeStack.Client(stack.Keycloak);
        await using var stream = await client.GetStreamAsync(
            new Uri("/realms/county/protocol/openid-connect/certs", UriKind.Relative), cancellationToken);
        using var jwks = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
        foreach (var key in jwks.RootElement.GetProperty("keys").EnumerateArray())
        {
            if (key.GetProperty("kty").GetString() != "RSA"
                || !key.TryGetProperty("kid", out var keyId)
                || keyId.GetString() != kid)
            {
                continue;
            }

            using var rsa = RSA.Create(new RSAParameters
            {
                Modulus = FromBase64Url(key.GetProperty("n").GetString()!),
                Exponent = FromBase64Url(key.GetProperty("e").GetString()!),
            });
            return rsa.ExportSubjectPublicKeyInfo();
        }

        throw new InvalidOperationException($"The realm's JWKS has no RSA key with the token's kid '{kid}'.");
    }

    private static string Encode(string json) => Base64Url(Encoding.UTF8.GetBytes(json));

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] FromBase64Url(string text)
    {
        var base64 = text.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(base64.PadRight(base64.Length + ((4 - (base64.Length % 4)) % 4), '='));
    }
}
