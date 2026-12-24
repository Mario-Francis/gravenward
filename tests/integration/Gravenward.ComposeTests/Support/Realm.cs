using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace Gravenward.ComposeTests.Support;

/// <summary>
/// Tokens from the demo realm, deploy/compose/keycloak/county-realm.json, fetched from the host. Every password and
/// secret here is that file's demo-only value. Assertion messages never hold token text (IDN-8).
/// </summary>
internal static class Realm
{
    public const string IssuerName = "keycloak";
    public const string PortalClient = "permits-portal";
    public const string SyncClient = "permits-sync-app";
    public const string ReaderClient = "records-reader";
    public const string ToolClient = "records-tool";

    public const string Contractor = "demo-contractor";
    public const string Vendor = "demo-vendor";
    public const string Supervisor = "demo-supervisor";

    private static readonly Dictionary<string, string> _secrets = new(StringComparer.Ordinal)
    {
        [SyncClient] = "demo-only-permits-sync-app-secret",
        [ReaderClient] = "demo-only-records-reader-secret",
        [ToolClient] = "demo-only-records-tool-secret",
    };

    private static readonly Dictionary<string, string> _passwords = new(StringComparer.Ordinal)
    {
        [Contractor] = "demo-only-contractor-password",
        [Vendor] = "demo-only-vendor-password",
        [Supervisor] = "demo-only-supervisor-password",
    };

    /// <summary>A user's access token, by the portal's password grant (local demo only).</summary>
    public static Task<string> UserTokenAsync(ComposeStack stack, string user, CancellationToken cancellationToken) =>
        RequestAsync(
            stack,
            [
                ("grant_type", "password"),
                ("client_id", PortalClient),
                ("username", user),
                ("password", _passwords[user]),
                ("scope", "openid"),
            ],
            cancellationToken);

    /// <summary>A confidential client's own access token, by the client credentials grant.</summary>
    public static Task<string> ClientTokenAsync(
        ComposeStack stack, string client, CancellationToken cancellationToken) =>
        RequestAsync(
            stack,
            [("grant_type", "client_credentials"), ("client_id", client), ("client_secret", _secrets[client])],
            cancellationToken);

    /// <summary>The token's payload, read without any check, to compare the gateway's claim mapping with.</summary>
    public static JsonElement Payload(string token)
    {
        var parts = token.Split('.');
        Assert.True(parts.Length == 3, "the token is not a signed JWT");
        var base64 = parts[1].Replace('-', '+').Replace('_', '/');
        base64 = base64.PadRight(base64.Length + ((4 - (base64.Length % 4)) % 4), '=');
        using var document = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(base64)));
        return document.RootElement.Clone();
    }

    /// <summary>The payload's string claim, or null.</summary>
    public static string? Claim(string token, string name) =>
        Payload(token).TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    public static AuthenticationHeaderValue Bearer(string token) => new("Bearer", token);

    /// <summary>The token with one signature character changed, well inside the signature (IDN-10 step 4).</summary>
    public static string TamperSignature(string token)
    {
        var chars = token.ToCharArray();
        var index = token.LastIndexOf('.') + 10;
        chars[index] = chars[index] == 'A' ? 'B' : 'A';
        return new string(chars);
    }

    private static async Task<string> RequestAsync(
        ComposeStack stack, (string Name, string Value)[] fields, CancellationToken cancellationToken)
    {
        using var client = ComposeStack.Client(stack.Keycloak);
        using var content = new FormUrlEncodedContent(
            fields.Select(field => new KeyValuePair<string?, string?>(field.Name, field.Value)));
        using var response = await client.PostAsync(
            new Uri("/realms/county/protocol/openid-connect/token", UriKind.Relative), content, cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            // An error response holds Keycloak's error code and description, never a token.
            throw new InvalidOperationException(string.Create(
                CultureInfo.InvariantCulture, $"the token request failed with {(int)response.StatusCode}: {body}"));
        }

        using var json = JsonDocument.Parse(body);
        return json.RootElement.GetProperty("access_token").GetString()
            ?? throw new InvalidOperationException("the token response has no access_token");
    }
}
