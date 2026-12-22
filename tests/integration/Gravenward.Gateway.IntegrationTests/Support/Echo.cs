using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>What LegacyRecords' echo endpoint says it received.</summary>
internal sealed class Echo
{
    private Echo(JsonElement root)
    {
        Method = root.GetProperty("method").GetString()!;
        Path = root.GetProperty("path").GetString()!;
        RawTarget = root.GetProperty("raw_target").GetString()!;
        QueryString = root.GetProperty("query_string").GetString()!;
        Body = root.GetProperty("body").GetString()!;
        BodyLength = root.GetProperty("body_length").GetInt32();
        BodySha256 = root.GetProperty("body_sha256").GetString()!;
        var headers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var header in root.GetProperty("headers").EnumerateObject())
        {
            headers[header.Name] = [.. header.Value.EnumerateArray().Select(value => value.GetString()!)];
        }

        Headers = headers;
    }

    public string Method { get; }

    public string Path { get; }

    public string RawTarget { get; }

    public string QueryString { get; }

    public string Body { get; }

    public int BodyLength { get; }

    public string BodySha256 { get; }

    public IReadOnlyDictionary<string, string[]> Headers { get; }

    public static Echo Parse(RawResponse response)
    {
        Assert.Equal(200, response.StatusCode);
        using var document = JsonDocument.Parse(response.Body);
        return new Echo(document.RootElement);
    }

    public static async Task<Echo> ReadAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
        return new Echo(document.RootElement);
    }

    /// <summary>The single value of a header, or null when it was not received; fails on more than one line.</summary>
    public string? Header(string name)
    {
        if (!Headers.TryGetValue(name, out var values))
        {
            return null;
        }

        return Assert.Single(values);
    }
}

/// <summary>The RTE-11 error shape, checked exactly.</summary>
internal static partial class GatewayErrors
{
    public static async Task<string> AssertAsync(HttpResponseMessage response, HttpStatusCode status, string reason, CancellationToken cancellationToken)
    {
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        Assert.Equal(status, response.StatusCode);
        Assert.Equal("application/json; charset=utf-8", response.Content.Headers.ContentType?.ToString());
        var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));
        Assert.Matches(Ulid(), requestId);
        Assert.Equal($$"""{"error":"{{reason}}","request_id":"{{requestId}}"}""", body);
        return requestId;
    }

    /// <summary>As <see cref="AssertAsync"/>, and fails on a repeated <c>X-Request-Id</c> or <c>WWW-Authenticate</c>.</summary>
    public static void AssertRaw(RawResponse response, int status, string reason)
    {
        Assert.Equal(status, response.StatusCode);
        Assert.Equal("application/json; charset=utf-8", response.Header("Content-Type"));
        var requestId = response.Header("X-Request-Id");
        Assert.NotNull(requestId);
        Assert.Matches(Ulid(), requestId);
        Assert.Equal(status == 401 ? "Bearer" : null, response.Header("WWW-Authenticate"));
        Assert.Equal($$"""{"error":"{{reason}}","request_id":"{{requestId}}"}""", response.Body);
    }

    [GeneratedRegex(@"\A[0-9A-HJKMNP-TV-Z]{26}\z")]
    public static partial Regex Ulid();
}
