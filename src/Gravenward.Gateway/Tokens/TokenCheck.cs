namespace Gravenward.Gateway.Tokens;

/// <summary>The outcome of <see cref="BearerTokenValidator"/>. Holds no token text (IDN-8).</summary>
internal sealed class TokenCheck
{
    private TokenCheck(
        string? reason,
        int statusCode,
        string? issuerName,
        string? subject,
        string? client,
        IReadOnlyList<string> roles,
        IReadOnlyList<string> scopes)
    {
        Reason = reason;
        StatusCode = statusCode;
        IssuerName = issuerName;
        Subject = subject;
        Client = client;
        Roles = roles;
        Scopes = scopes;
    }

    public bool Succeeded => Reason is null;

    /// <summary>A <see cref="TokenReasons"/> code, or null on success.</summary>
    public string? Reason { get; }

    /// <summary>200 on success; 401, or 503 for <see cref="TokenReasons.IssuerUnavailable"/>.</summary>
    public int StatusCode { get; }

    /// <summary>The policy name of the issuer chosen by IDN-11, once one was chosen, also on failure.</summary>
    public string? IssuerName { get; }

    public string? Subject { get; }

    public string? Client { get; }

    /// <summary>Empty unless succeeded.</summary>
    public IReadOnlyList<string> Roles { get; }

    /// <summary>Empty unless succeeded.</summary>
    public IReadOnlyList<string> Scopes { get; }

    public static TokenCheck Fail(string reason, string? issuerName = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(reason);
        var status = reason == TokenReasons.IssuerUnavailable ? StatusCodes.Status503ServiceUnavailable : StatusCodes.Status401Unauthorized;
        return new TokenCheck(reason, status, issuerName, null, null, [], []);
    }

    public static TokenCheck Success(
        string issuerName,
        string? subject,
        string? client,
        IReadOnlyList<string> roles,
        IReadOnlyList<string> scopes)
    {
        ArgumentException.ThrowIfNullOrEmpty(issuerName);
        ArgumentNullException.ThrowIfNull(roles);
        ArgumentNullException.ThrowIfNull(scopes);
        return new TokenCheck(null, StatusCodes.Status200OK, issuerName, subject, client, roles, scopes);
    }
}
