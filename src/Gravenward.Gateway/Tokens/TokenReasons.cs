namespace Gravenward.Gateway.Tokens;

/// <summary>The token reason codes of section 7.4.</summary>
internal static class TokenReasons
{
    public const string MissingToken = "missing_token";
    public const string InvalidToken = "invalid_token";
    public const string ExpiredToken = "expired_token";
    public const string NotYetValid = "not_yet_valid";
    public const string WrongIssuer = "wrong_issuer";
    public const string WrongAudience = "wrong_audience";
    public const string UnsupportedAlgorithm = "unsupported_algorithm";
    public const string IssuerUnavailable = "issuer_unavailable";
}
