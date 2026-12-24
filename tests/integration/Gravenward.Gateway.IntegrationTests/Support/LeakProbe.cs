using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using Gravenward.Gateway.Tests.Support;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>
/// IDN-8, AUD-11, section 8: requests that take a token, a query value and a cookie down each path that handles them,
/// and the check that none of them, nor the request path, is in what the gateway wrote or exported. The token path is
/// a real one: an <c>http://</c> issuer (<see cref="HttpIdentityProvider"/>, hence
/// <c>GRAVENWARD_ALLOW_HTTP_ISSUERS=true</c>), a rule that needs its token, a token with a bad signature, an expired
/// one, a valid one allowed, and a valid one to an older system that does not answer.
/// </summary>
internal sealed class LeakProbe
{
    /// <summary>The path of the requests with a token; never in telemetry, which names the route only.</summary>
    public const string RecordPath = "/api/records/R-2001";

    private const string _closedPath = "/closed/R-2001";
    private const string _recordId = "R-2001";

    private readonly HttpIdentityProvider _identity;
    private readonly string _queryValue;
    private readonly string _closedUpstream;
    private readonly List<string> _tokens = [];

    public LeakProbe(HttpIdentityProvider identity, string queryValue)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentException.ThrowIfNullOrEmpty(queryValue);
        _identity = identity;
        _queryValue = queryValue;
        _closedUpstream = string.Create(CultureInfo.InvariantCulture, $"http://127.0.0.1:{LoopbackPorts.Closed()}");
    }

    /// <summary>The gateway setting the probe's <c>http://</c> issuer needs (IDN-12).</summary>
    public static KeyValuePair<string, string> Setting { get; } = new("GRAVENWARD_ALLOW_HTTP_ISSUERS", "true");

    /// <summary>
    /// The policy: the probe's issuer; <c>records</c> to <paramref name="records"/>, with a public echo rule and a rule
    /// that needs the <c>records.read</c> scope; <c>closed</c> to a port nothing listens on, with the same rule.
    /// </summary>
    public string Policy(Uri records)
    {
        ArgumentNullException.ThrowIfNull(records);
        return $$"""
            version: 1
            {{_identity.IssuersYaml}}
            routes:
              - id: records
                match: { path_prefix: /api/records }
                upstream: {{records}}
                protocol: http
                rules:
                  - { id: echo, effect: allow, path: /api/records/echo/**, public: true }
                  - { id: records-read, effect: allow, path: /api/records/**, require: { scopes: [records.read] } }
              - id: closed
                match: { path_prefix: /closed }
                upstream: {{_closedUpstream}}
                protocol: http
                rules:
                  - { id: closed-read, effect: allow, path: /closed/**, require: { scopes: [records.read] } }
            """;
    }

    /// <summary>Sends the requests, each with the query value and a cookie, and checks how each was answered.</summary>
    public async Task SendAsync(HttpClient client, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);

        var expired = TestTokens.Claims(_identity.Authority, DateTimeOffset.UtcNow.AddHours(-1));
        expired["scp"] = "records.read";

        var badSignature = TestTokens.TamperSignature(_identity.Token());
        await SendAsync(client, RecordPath, badSignature, HttpStatusCode.Unauthorized, cancellationToken);
        var expiredToken = TestTokens.Sign(_identity.Key, expired);
        await SendAsync(client, RecordPath, expiredToken, HttpStatusCode.Unauthorized, cancellationToken);
        await SendAsync(client, RecordPath, _identity.Token(), HttpStatusCode.OK, cancellationToken);
        await SendAsync(client, _closedPath, _identity.Token(), HttpStatusCode.BadGateway, cancellationToken);
        await SendAsync(client, "/api/records/echo/x", _identity.Token(), HttpStatusCode.OK, cancellationToken);
    }

    /// <summary>
    /// Fails when <paramref name="text"/> holds the query value, the cookie, any part of a token that was sent, or the
    /// path of a request with a token.
    /// </summary>
    public void AssertNoLeak(string text, string where)
    {
        ArgumentNullException.ThrowIfNull(text);
        Assert.False(text.Contains(_queryValue, StringComparison.Ordinal), $"{where} holds the query value");
        Assert.False(text.Contains(RecordPath, StringComparison.Ordinal), $"{where} holds the request path");
        Assert.False(text.Contains(_closedPath, StringComparison.Ordinal), $"{where} holds the request path");
        Assert.False(text.Contains(_recordId, StringComparison.Ordinal), $"{where} holds part of the request path");
        foreach (var token in _tokens)
        {
            foreach (var part in token.Split('.'))
            {
                Assert.False(text.Contains(part, StringComparison.Ordinal), $"{where} holds part of a token");
            }
        }
    }

    private async Task SendAsync(
        HttpClient client, string path, string token, HttpStatusCode expected, CancellationToken cancellationToken)
    {
        _tokens.Add(token);
        using var request = new HttpRequestMessage(
            HttpMethod.Get, new Uri($"{path}?secret={_queryValue}", UriKind.Relative));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.TryAddWithoutValidation("Cookie", $"session={_queryValue}");
        using var response = await client.SendAsync(request, cancellationToken);
        Assert.True(response.StatusCode == expected, $"{path} was answered {response.StatusCode}, not {expected}");
    }
}
