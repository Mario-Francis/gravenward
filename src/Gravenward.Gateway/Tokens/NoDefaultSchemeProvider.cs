using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace Gravenward.Gateway.Tokens;

/// <summary>
/// The issuer schemes (IDN-5) without a default scheme. WebApplication adds the authentication middleware by itself when
/// authentication services are registered, and with a single scheme the framework makes that scheme the default, so the
/// library's JwtBearer handler would check every request's token ahead of the gateway, public rules included (IDN-7).
/// With no default scheme that middleware runs no handler.
/// </summary>
internal sealed class NoDefaultSchemeProvider : AuthenticationSchemeProvider
{
    private static readonly Task<AuthenticationScheme?> _none = Task.FromResult<AuthenticationScheme?>(null);

    public NoDefaultSchemeProvider(IOptions<AuthenticationOptions> options)
        : base(options)
    {
    }

    public override Task<AuthenticationScheme?> GetDefaultAuthenticateSchemeAsync() => _none;

    public override Task<AuthenticationScheme?> GetDefaultChallengeSchemeAsync() => _none;

    public override Task<AuthenticationScheme?> GetDefaultForbidSchemeAsync() => _none;

    public override Task<AuthenticationScheme?> GetDefaultSignInSchemeAsync() => _none;

    public override Task<AuthenticationScheme?> GetDefaultSignOutSchemeAsync() => _none;
}
