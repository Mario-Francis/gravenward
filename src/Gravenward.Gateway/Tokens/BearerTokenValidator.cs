using System.Text.Json;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Gravenward.Gateway.Tokens;

/// <summary>
/// Runs the IDN-10 checks in their required order with our own code, using the library only to parse the token and verify
/// its signature, and maps the caller's identity (IDN-6). Never logs, and never returns token text (IDN-8).
/// </summary>
internal sealed class BearerTokenValidator
{
    private const string _bearerScheme = "Bearer";

    // Duplicate claim names are refused, so no claim can read differently here than in the library.
    private static readonly JsonDocumentOptions _jsonOptions = new() { AllowDuplicateProperties = false };

    private readonly JsonWebTokenHandler _handler = new();
    private readonly IssuerRegistry _registry;
    private readonly TimeProvider _timeProvider;
    private readonly double _clockSkewSeconds;

    public BearerTokenValidator(IssuerRegistry registry, GatewaySettings settings, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(timeProvider);
        _registry = registry;
        _timeProvider = timeProvider;
        _clockSkewSeconds = settings.ClockSkewSeconds;
    }

    public Task<TokenCheck> ValidateAsync(HttpRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        return ValidateAsync(request.Headers, cancellationToken);
    }

    public async Task<TokenCheck> ValidateAsync(IHeaderDictionary headers, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(headers);

        if (ReadBearerToken(headers.Authorization, out var token) is { } headerProblem)
        {
            return TokenCheck.Fail(headerProblem);
        }

        // (1) A well-formed signed JWT: three segments (five is JWE) and JSON header and payload. Our own parse runs
        // first, so the library's stricter claim parsing cannot change which step decides the reason.
        var segments = token.Split('.');
        if (segments.Length != 3)
        {
            return TokenCheck.Fail(TokenReasons.InvalidToken);
        }

        using var header = ParseSegment(segments[0]);
        using var payloadDocument = ParseSegment(segments[1]);
        if (header is null
            || payloadDocument is null
            || !header.RootElement.TryGetProperty("alg", out var algorithm)
            || algorithm.ValueKind != JsonValueKind.String
            || !TryReadText(algorithm, out var algorithmName))
        {
            return TokenCheck.Fail(TokenReasons.InvalidToken);
        }

        // (2)
        if (!TokenAlgorithms.IsAllowed(algorithmName))
        {
            return TokenCheck.Fail(TokenReasons.UnsupportedAlgorithm);
        }

        // (3) IDN-11, from the unverified payload.
        var payload = payloadDocument.RootElement;
        if (!payload.TryGetProperty("iss", out var issuerClaim)
            || issuerClaim.ValueKind != JsonValueKind.String
            || !TryReadText(issuerClaim, out var issuerValue))
        {
            return TokenCheck.Fail(TokenReasons.InvalidToken);
        }

        // Read before the lookup: an issuer that finishes loading in between must not turn into wrong_issuer.
        var allLoaded = _registry.AllLoaded;
        if (!_registry.TryFindByDiscoveryIssuer(issuerValue, out var issuer))
        {
            return TokenCheck.Fail(allLoaded ? TokenReasons.WrongIssuer : TokenReasons.IssuerUnavailable);
        }

        if (!_handler.CanReadToken(token))
        {
            return TokenCheck.Fail(TokenReasons.InvalidToken, issuer.Name);
        }

        // (4) Only the chosen issuer's keys.
        var configuration = await issuer.ConfigurationManager.GetConfigurationAsync(cancellationToken);
        var signature = await ValidateSignatureAsync(token, issuer, issuerValue, configuration);
        // IDN-2: refresh only for a key ID we don't have; a token without one must not use up the refresh allowance.
        if (signature.Exception is SecurityTokenSignatureKeyNotFoundException
            && header.RootElement.TryGetProperty("kid", out var keyId)
            && keyId.ValueKind == JsonValueKind.String
            && TryReadText(keyId, out _)
            && await issuer.RefreshAsync(cancellationToken) is { } refreshed)
        {
            signature = await ValidateSignatureAsync(token, issuer, issuerValue, refreshed);
        }

        if (!signature.IsValid)
        {
            return TokenCheck.Fail(TokenReasons.InvalidToken, issuer.Name);
        }

        // (5)
        if (CheckLifetime(payload) is { } lifetimeProblem)
        {
            return TokenCheck.Fail(lifetimeProblem, issuer.Name);
        }

        // (6)
        if (!HasAllowedAudience(payload, issuer.Policy.Audiences))
        {
            return TokenCheck.Fail(TokenReasons.WrongAudience, issuer.Name);
        }

        // A mapped claim that cannot be read fails the token instead of being dropped, so no caller is mapped from
        // only part of its claims. This runs after step 6, so the IDN-10 order is unchanged.
        var claims = issuer.Policy.Claims;
        if (!TryReadString(payload, claims.Subject, out var subject)
            || !TryReadString(payload, claims.Client, out var client)
            || !TryReadList(payload, claims.Roles, out var roles)
            || !TryReadList(payload, claims.Scopes, out var scopes))
        {
            return TokenCheck.Fail(TokenReasons.InvalidToken, issuer.Name);
        }

        return TokenCheck.Success(issuer.Name, subject, client, roles, scopes);
    }

    /// <returns>Null with the token, or the reason there is none to validate.</returns>
    private static string? ReadBearerToken(StringValues authorization, out string token)
    {
        token = string.Empty;
        if (authorization.Count == 0)
        {
            return TokenReasons.MissingToken;
        }

        if (authorization.Count > 1)
        {
            return TokenReasons.InvalidToken;
        }

        var value = authorization[0] ?? string.Empty;
        var space = value.IndexOf(' ');
        var scheme = space < 0 ? value : value[..space];

        if (!scheme.Equals(_bearerScheme, StringComparison.OrdinalIgnoreCase))
        {
            return TokenReasons.MissingToken;
        }

        token = space < 0 ? string.Empty : value[(space + 1)..].Trim();
        return token.Length == 0 ? TokenReasons.InvalidToken : null;
    }

    private static JsonDocument? ParseSegment(string encoded)
    {
        byte[] bytes;
        try
        {
            bytes = Base64UrlEncoder.DecodeBytes(encoded);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return null;
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(bytes.AsMemory(), _jsonOptions);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            // System.Text.Json reports a name it cannot unescape, such as an escaped lone surrogate, with
            // InvalidOperationException.
            return null;
        }

        if (document.RootElement.ValueKind != JsonValueKind.Object || !HasReadableNames(document.RootElement))
        {
            document.Dispose();
            return null;
        }

        return document;
    }

    // TryGetProperty unescapes the names it compares and throws on one it cannot read, so such a header or payload is
    // not well-formed (step 1), as with duplicate names.
    private static bool HasReadableNames(JsonElement root)
    {
        try
        {
            foreach (var member in root.EnumerateObject())
            {
                if (HasUnpairedSurrogate(member.Name))
                {
                    return false;
                }
            }
        }
        catch (InvalidOperationException)
        {
            return false;
        }

        return true;
    }

    private Task<TokenValidationResult> ValidateSignatureAsync(
        string token,
        IssuerState issuer,
        string issuerValue,
        OpenIdConnectConfiguration configuration)
    {
        // Lifetime and audience are checked after the signature by our own code, so a token that is both expired and
        // badly signed gives invalid_token (IDN-10).
        var parameters = issuer.ValidationParameters.Clone();
        parameters.IssuerSigningKeys = configuration.SigningKeys;
        parameters.ValidIssuer = issuerValue;
        parameters.ValidateLifetime = false;
        parameters.RequireExpirationTime = false;
        parameters.ValidateAudience = false;
        return _handler.ValidateTokenAsync(token, parameters);
    }

    private string? CheckLifetime(JsonElement payload)
    {
        var now = _timeProvider.GetUtcNow().ToUnixTimeMilliseconds() / 1000.0;

        if (!payload.TryGetProperty("exp", out var expires) || !TryReadNumericDate(expires, out var expiresAt))
        {
            return TokenReasons.InvalidToken;
        }

        // RFC 7519: expired on or after exp.
        if (now >= expiresAt + _clockSkewSeconds)
        {
            return TokenReasons.ExpiredToken;
        }

        if (payload.TryGetProperty("nbf", out var notBefore))
        {
            if (!TryReadNumericDate(notBefore, out var notBeforeAt))
            {
                return TokenReasons.InvalidToken;
            }

            if (now + _clockSkewSeconds < notBeforeAt)
            {
                return TokenReasons.NotYetValid;
            }
        }

        return null;
    }

    private static bool TryReadNumericDate(JsonElement element, out double seconds)
    {
        seconds = 0;
        return element.ValueKind == JsonValueKind.Number && element.TryGetDouble(out seconds) && double.IsFinite(seconds);
    }

    private static bool HasAllowedAudience(JsonElement payload, IReadOnlyList<string> allowed)
    {
        if (!payload.TryGetProperty("aud", out var audience))
        {
            return false;
        }

        if (audience.ValueKind == JsonValueKind.String)
        {
            return TryReadText(audience, out var value) && Contains(allowed, value);
        }

        if (audience.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in audience.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String
                    && TryReadText(item, out var value)
                    && Contains(allowed, value))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool Contains(IReadOnlyList<string> values, string value)
    {
        for (var i = 0; i < values.Count; i++)
        {
            if (string.Equals(values[i], value, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    // Section 6.2: the first claim present is used. A present claim that is not a string gives no value. False only
    // when the string that would be used cannot be read.
    private static bool TryReadString(JsonElement payload, IReadOnlyList<string> claimNames, out string? value)
    {
        value = null;
        for (var i = 0; i < claimNames.Count; i++)
        {
            if (payload.TryGetProperty(claimNames[i], out var claim))
            {
                if (claim.ValueKind != JsonValueKind.String)
                {
                    return true;
                }

                if (!TryReadText(claim, out var text))
                {
                    return false;
                }

                value = text;
                return true;
            }
        }

        return true;
    }

    // Section 6.2: a string is split on spaces; an array is used as is, keeping only its strings. False only when a
    // string that would be used cannot be read.
    private static bool TryReadList(
        JsonElement payload,
        IReadOnlyList<string> claimNames,
        out IReadOnlyList<string> values)
    {
        values = Array.Empty<string>();
        for (var i = 0; i < claimNames.Count; i++)
        {
            if (!payload.TryGetProperty(claimNames[i], out var claim))
            {
                continue;
            }

            if (claim.ValueKind == JsonValueKind.String)
            {
                if (!TryReadText(claim, out var text))
                {
                    return false;
                }

                values = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                return true;
            }

            if (claim.ValueKind == JsonValueKind.Array)
            {
                var list = new List<string>(claim.GetArrayLength());
                foreach (var item in claim.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String)
                    {
                        continue;
                    }

                    if (!TryReadText(item, out var text))
                    {
                        return false;
                    }

                    list.Add(text);
                }

                values = list.AsReadOnly();
            }

            return true;
        }

        return true;
    }

    // For a string element. GetString throws for an escaped lone surrogate; the check after it keeps an unpaired
    // surrogate out even if a later System.Text.Json returns one instead.
    private static bool TryReadText(JsonElement element, out string text)
    {
        text = string.Empty;
        string? value;
        try
        {
            value = element.GetString();
        }
        catch (InvalidOperationException)
        {
            return false;
        }

        if (value is null || HasUnpairedSurrogate(value))
        {
            return false;
        }

        text = value;
        return true;
    }

    private static bool HasUnpairedSurrogate(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            if (char.IsHighSurrogate(text[i]) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                i++;
            }
            else if (char.IsSurrogate(text[i]))
            {
                return true;
            }
        }

        return false;
    }
}
