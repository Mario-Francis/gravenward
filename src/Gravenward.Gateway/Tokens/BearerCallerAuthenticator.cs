using Gravenward.Core.Decisions;

namespace Gravenward.Gateway.Tokens;

/// <summary>
/// Step 4 of section 6.3 for one request: the bearer token in its headers, checked by <see cref="BearerTokenValidator"/>.
/// Exceptions are not caught: the decision engine turns them into 503 <c>internal_error</c> (NFR-2).
/// </summary>
internal sealed class BearerCallerAuthenticator : ICallerAuthenticator
{
    private readonly BearerTokenValidator _validator;
    private readonly IHeaderDictionary _headers;

    public BearerCallerAuthenticator(BearerTokenValidator validator, IHeaderDictionary headers)
    {
        ArgumentNullException.ThrowIfNull(validator);
        ArgumentNullException.ThrowIfNull(headers);
        _validator = validator;
        _headers = headers;
    }

    /// <summary>
    /// The check made, once the engine has asked for one; the audit entry takes the issuer chosen from it when the token
    /// failed (section 7.2). Null when no token was checked.
    /// </summary>
    public TokenCheck? Check { get; private set; }

    public async Task<AuthenticationResult> AuthenticateAsync(CancellationToken cancellationToken)
    {
        var check = await _validator.ValidateAsync(_headers, cancellationToken);
        Check = check;
        return ToResult(check);
    }

    internal static AuthenticationResult ToResult(TokenCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);

        if (check.Reason is { } reason)
        {
            return AuthenticationResult.Failure(reason);
        }

        var issuer = check.IssuerName ?? throw new InvalidOperationException("A successful token check has no issuer.");

        // A token without a subject still signs the caller in; the subject stays null, never "anonymous".
        return AuthenticationResult.Success(new Caller(issuer, check.Subject, check.Client, check.Roles, check.Scopes));
    }
}
