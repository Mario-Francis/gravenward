using Gravenward.Core.Decisions;
using static Gravenward.Core.Tests.Decisions.DecisionTest;

namespace Gravenward.Core.Tests.Decisions;

public sealed class AuthenticationResultTests
{
    [Theory]
    [InlineData("missing_token", 401)]
    [InlineData("invalid_token", 401)]
    [InlineData("expired_token", 401)]
    [InlineData("not_yet_valid", 401)]
    [InlineData("wrong_issuer", 401)]
    [InlineData("wrong_audience", 401)]
    [InlineData("unsupported_algorithm", 401)]
    [InlineData("issuer_unavailable", 503)]
    public void FailureMapsToItsStatus(string reason, int expectedStatus)
    {
        var result = AuthenticationResult.Failure(reason);

        Assert.False(result.Succeeded);
        Assert.Equal(reason, result.FailureReason);
        Assert.Equal(expectedStatus, result.StatusCode);
        Assert.Null(result.Caller);
    }

    [Theory]
    [InlineData("")]
    [InlineData("no_route")]
    [InlineData("internal_error")]
    [InlineData("allowed")]
    [InlineData("MISSING_TOKEN")]
    [InlineData("missing_token ")]
    public void UnknownFailureReasonIsRejected(string code)
    {
        Assert.Throws<ArgumentException>("reason", () => AuthenticationResult.Failure(code));
    }

    [Fact]
    public void SuccessCarriesTheCaller()
    {
        var caller = User(roles: "Reader", scopes: "a.read", client: "app-one");

        var result = AuthenticationResult.Success(caller);

        Assert.True(result.Succeeded);
        Assert.Same(caller, result.Caller);
        Assert.Null(result.FailureReason);
        Assert.Equal(200, result.StatusCode);
    }

    [Fact]
    public void AnonymousCannotBeAnAuthenticatedCaller()
    {
        Assert.Throws<ArgumentException>("caller", () => AuthenticationResult.Success(Caller.Anonymous));
    }

    [Fact]
    public void AnonymousHasNoIdentity()
    {
        var anonymous = Caller.Anonymous;

        Assert.True(anonymous.IsAnonymous);
        Assert.Empty(anonymous.Issuer);
        Assert.Null(anonymous.Subject);
        Assert.Null(anonymous.Client);
        Assert.Empty(anonymous.Roles);
        Assert.Empty(anonymous.Scopes);
    }

    [Fact]
    public void CallerKeepsItsOwnCopyOfRoles()
    {
        var roles = new List<string> { "Reader" };
        var caller = new Caller("idp", "user-1", client: null, roles, Array.Empty<string>());

        roles.Add("Admin");

        Assert.False(caller.IsAnonymous);
        Assert.Equal("Reader", Assert.Single(caller.Roles));
    }

    [Fact]
    public void CallerNeedsAnIssuer()
    {
        Assert.Throws<ArgumentException>("issuer", () => new Caller(string.Empty, "user-1", client: null, Array.Empty<string>(), Array.Empty<string>()));
    }
}
