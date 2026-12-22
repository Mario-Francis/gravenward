using System.Diagnostics.CodeAnalysis;

namespace Gravenward.Core.Decisions;

public sealed class AuthenticationResult
{
    private AuthenticationResult(Caller? caller, string? failureReason, int statusCode)
    {
        Caller = caller;
        FailureReason = failureReason;
        StatusCode = statusCode;
    }

    [MemberNotNullWhen(true, nameof(Caller))]
    [MemberNotNullWhen(false, nameof(FailureReason))]
    public bool Succeeded
    {
        get
        {
            if (Caller is not null)
            {
                return true;
            }

            if (FailureReason is not null)
            {
                return false;
            }

            throw new InvalidOperationException("The result has neither a caller nor a failure reason.");
        }
    }

    public Caller? Caller { get; }

    public string? FailureReason { get; }

    // 200 on success; otherwise per section 7.4.
    public int StatusCode { get; }

    public static AuthenticationResult Success(Caller caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        if (caller.IsAnonymous)
        {
            throw new ArgumentException("An authenticated caller cannot be anonymous.", nameof(caller));
        }

        return new AuthenticationResult(caller, failureReason: null, statusCode: 200);
    }

    public static AuthenticationResult Failure(string reason)
    {
        ArgumentNullException.ThrowIfNull(reason);
        var statusCode = reason switch
        {
            "missing_token" or "invalid_token" or "expired_token" or "not_yet_valid" or "wrong_issuer" or "wrong_audience"
                or "unsupported_algorithm" => 401,
            "issuer_unavailable" => 503,
            _ => throw new ArgumentException("Not a token check reason code from section 7.4.", nameof(reason)),
        };

        return new AuthenticationResult(caller: null, reason, statusCode);
    }
}
