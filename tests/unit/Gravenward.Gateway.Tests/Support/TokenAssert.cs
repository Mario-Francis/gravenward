using Gravenward.Gateway.Tokens;

namespace Gravenward.Gateway.Tests.Support;

internal static class TokenAssert
{
    public static void Rejected(string reason, TokenCheck check)
    {
        Assert.False(check.Succeeded);
        Assert.Equal(reason, check.Reason);
        Assert.Equal(reason == TokenReasons.IssuerUnavailable ? 503 : 401, check.StatusCode);
        Assert.Null(check.Subject);
        Assert.Null(check.Client);
        Assert.Empty(check.Roles);
        Assert.Empty(check.Scopes);
    }

    public static void Accepted(string issuerName, TokenCheck check)
    {
        Assert.True(check.Succeeded, $"rejected with {check.Reason}");
        Assert.Null(check.Reason);
        Assert.Equal(200, check.StatusCode);
        Assert.Equal(issuerName, check.IssuerName);
    }

    public static string Join(IEnumerable<string> values) => string.Join(",", values);
}
