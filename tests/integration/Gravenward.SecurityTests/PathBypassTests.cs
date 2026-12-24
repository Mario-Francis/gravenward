using Gravenward.SecurityTests.Support;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.SecurityTests;

// TST-6 path bypasses (POL-7) through the real gateway, every target sent as raw bytes. The policy denies the plain
// path each alias stands for and allows everything else on the route (SecurityGatewayBase.Policy), so each alias would
// be allowed if the path check let it through; the positive control is that plain path, which gets explicit_deny. The
// requirement's /a/... and /admin... are under the route's /api/records. Raw bytes that Kestrel refuses itself are in
// RawTargetTests.
public sealed class PathBypassTests(SecurityGateway gateway) : IClassFixture<SecurityGateway>
{
    private const string _admin = "/api/records/admin";
    private const string _aAdmin = "/api/records/a/admin";

    // Kestrel removes the dot segments before the app sees the path, so this is the raw target check (RawTargetCheck).
    [Theory]
    [SecurityCase("P7-01")]
    [InlineData("/api/records/a/../admin")]
    [InlineData("/api/records/a/b/../../admin")]
    public async Task DotDotSegmentIsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin);
    }

    [Theory]
    [SecurityCase("P7-02")]
    [InlineData("/api/records/a/%2e%2e/admin")]
    [InlineData("/api/records/a/%2E%2E/admin")]
    [InlineData("/api/records/a/.%2e/admin")]
    [InlineData("/api/records/a/%2e./admin")]
    public async Task EncodedDotDotSegmentIsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin);
    }

    // Decoded once by Kestrel to /a/%2e%2e/admin; an older system that decodes again would reach /admin.
    [Fact]
    [SecurityCase("P7-03")]
    public async Task DoubleEncodedDotDotSegmentIsRejected()
    {
        await gateway.AliasRejectedAsync("/api/records/a/%252e%252e/admin", _admin);
    }

    // Servers that read ;x=1 as a path parameter serve /a/admin.
    [Theory]
    [SecurityCase("P7-04")]
    [InlineData("/api/records/a;x=1/admin", _aAdmin)]
    [InlineData("/api/records/admin;x=1", _admin)]
    [InlineData("/api/records/a%3Bx=1/admin", _aAdmin)]
    public async Task SemicolonIsRejected(string target, string plainPath)
    {
        await gateway.AliasRejectedAsync(target, plainPath);
    }

    // Encoded here; the raw backslash is in RawTargetTests.
    [Theory]
    [SecurityCase("P7-05")]
    [InlineData("/api/records/a%5C..%5Cadmin")]
    [InlineData("/api/records/a%5cadmin%5c")]
    public async Task EncodedBackslashIsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin);
    }

    [Theory]
    [SecurityCase("P7-06")]
    [InlineData("/api/records/a//admin", _aAdmin)]
    [InlineData("/api/records//admin", _admin)]
    public async Task EmptySegmentIsRejected(string target, string plainPath)
    {
        await gateway.AliasRejectedAsync(target, plainPath);
    }

    // Windows/IIS serves /admin for each of these trailing dot and space forms.
    [Fact]
    [SecurityCase("P7-07")]
    public async Task TrailingDotIsRejected()
    {
        await gateway.AliasRejectedAsync("/api/records/admin.", _admin);
    }

    [Fact]
    [SecurityCase("P7-08")]
    public async Task EncodedTrailingSpaceIsRejected()
    {
        await gateway.AliasRejectedAsync("/api/records/admin%20", _admin);
    }

    [Theory]
    [SecurityCase("P7-09")]
    [InlineData("/api/records/admin%2e")]
    [InlineData("/api/records/admin%2E")]
    public async Task EncodedTrailingDotIsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin);
    }

    [Fact]
    [SecurityCase("P7-10")]
    public async Task TrailingDotBeforeAnotherSegmentIsRejected()
    {
        await gateway.AliasRejectedAsync("/api/records/admin./x", _admin + "/x");
    }

    [Theory]
    [SecurityCase("P7-11")]
    [InlineData("/api/records/admin...")]
    [InlineData("/api/records/admin.%20.")]
    public async Task TrailingDotsAreRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin);
    }

    [Theory]
    [SecurityCase("P7-12")]
    [InlineData("/api/records/admin::$DATA")]
    [InlineData("/api/records/admin%3A%3A$DATA")]
    [InlineData("/api/records/admin::$DATA/x")]
    public async Task AlternateDataStreamIsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin);
    }

    // ADMINI~1 is the 8.3 short name of administration.
    [Theory]
    [SecurityCase("P7-13")]
    [InlineData("/api/records/ADMINI~1")]
    [InlineData("/api/records/admini~1/x")]
    [InlineData("/api/records/ADMINI%7E1")]
    public async Task ShortNameIsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, "/api/records/administration");
    }

    // The short-names route sets allow_tilde_digit: true, which lets short names through and nothing else.
    [Fact]
    [SecurityCase("P7-14")]
    public async Task ShortNameIsAllowedOnlyOnARouteThatAllowsIt()
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get("/api/short/ADMINI~1", gateway.Token()));

        Assert.Equal("/api/short/ADMINI~1", forwarded.Echo.Path);
        await gateway.DeniedAsync(RawRequest.Get("/api/short/ADMINI~1.", gateway.Token()), 400, "path_rejected");
        await gateway.DeniedAsync(RawRequest.Get("/api/short/ADMINI~1::$DATA", gateway.Token()), 400, "path_rejected");
        await gateway.DeniedAsync(RawRequest.Get("/api/short/administration", gateway.Token()), 403, "explicit_deny");
    }

    // %00 never reaches the gateway: Kestrel's decoder refuses a null byte in the path with a 400 of its own.
    [Theory]
    [SecurityCase("P7-15")]
    [InlineData("/api/records/admin%01")]
    [InlineData("/api/records/admin%1F")]
    [InlineData("/api/records/admin%7F")]
    [InlineData("/api/records/admin%09")]
    [InlineData("/api/records/admin%0D%0A")]
    [InlineData("/api/records/admin%C2%85")]
    public async Task ControlCharacterIsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin);
    }

    [Fact]
    [SecurityCase("P7-15")]
    public async Task EncodedNullIsRefusedByKestrel()
    {
        await gateway.KestrelRefusedAsync(RawRequest.Get("/api/records/admin%00", gateway.Token()));
    }

    // Kestrel leaves bytes that are not valid UTF-8 encoded, so the % stays; overlong forms of '.' never become dots.
    [Theory]
    [SecurityCase("P7-16")]
    [InlineData("/api/records/admin%FF")]
    [InlineData("/api/records/admin%C3")]
    [InlineData("/api/records/a/%C0%AE%C0%AE/admin")]
    [InlineData("/api/records/a/%E0%80%AE%E0%80%AE/admin")]
    [InlineData("/api/records/admin%ED%A0%80")]
    public async Task InvalidUtf8IsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin);
    }

    [Theory]
    [SecurityCase("P7-17")]
    [InlineData("/api/records/./admin")]
    [InlineData("/api/records/%2e/admin")]
    [InlineData("/api/records/admin/.")]
    public async Task DotSegmentIsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin);
    }

    [Theory]
    [SecurityCase("P7-18")]
    [InlineData("/api/records/admin%20/x")]
    [InlineData("/api/records/admin.%20/x")]
    public async Task SegmentEndingInASpaceInMidPathIsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin + "/x");
    }

    [Theory]
    [SecurityCase("P7-19")]
    [InlineData("/api/records/admin:x")]
    [InlineData("/api/records/admin:")]
    [InlineData("/api/records/admin%3A")]
    public async Task BareColonIsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin);
    }

    // Kestrel keeps %2F as three characters; an older system that decodes it would see the slashes.
    [Theory]
    [SecurityCase("P7-20")]
    [InlineData("/api/records/x%2F..%2Fadmin", _admin)]
    [InlineData("/api/records/admin%2Fx", _admin + "/x")]
    [InlineData("/api/records/a%2Fadmin", _aAdmin)]
    public async Task PercentLeftByAnEncodedSlashIsRejected(string target, string plainPath)
    {
        await gateway.AliasRejectedAsync(target, plainPath);
    }

    // The older system receives the path that was matched and recorded, decoded once, with the query as sent.
    [Theory]
    [SecurityCase("P7-21")]
    [InlineData("/api/records/R-2001", "/api/records/R-2001", "")]
    [InlineData("/api/records/%C3%BCber/%E6%97%A5", "/api/records/\u00FCber/\u65E5", "")]
    [InlineData("/api/records/a%20b/c", "/api/records/a b/c", "")]
    [InlineData("/api/records/a..b/.well-known/~user", "/api/records/a..b/.well-known/~user", "")]
    [InlineData("/api/records/a+b@c=d,e!f", "/api/records/a+b@c=d,e!f", "")]
    [InlineData("/api/records/a%3Fb%23c", "/api/records/a?b#c", "")]
    [InlineData("/api/records/x?path=/../admin&a=%2e%2e", "/api/records/x", "?path=/../admin&a=%2e%2e")]
    public async Task ForwardedPathIsTheMatchedPath(string target, string matchedPath, string query)
    {
        var forwarded = await gateway.ForwardedAsync(RawRequest.Get(target, gateway.Token()));

        Assert.Equal(matchedPath, Text(forwarded.Decision, "path"));
        Assert.Equal(matchedPath, forwarded.Echo.Path);
        Assert.Equal(query, forwarded.Echo.QueryString);
        var rawPath = forwarded.Echo.RawTarget.Split('?')[0];
        Assert.Equal(matchedPath, Uri.UnescapeDataString(rawPath));
        Assert.Equal(query, forwarded.Echo.RawTarget[rawPath.Length..]);
    }

    // The path is matched as decoded once, and case-insensitively (POL-8), so these reach the deny on /admin.
    [Theory]
    [SecurityCase("P7-21")]
    [InlineData("/api/records/%61dmin")]
    [InlineData("/api/records/ADMIN")]
    [InlineData("/api/records/Admin/x")]
    public async Task EncodedOrRecasedPlainPathIsTheDeniedPath(string target)
    {
        await gateway.DeniedAsync(RawRequest.Get(target, gateway.Token()), 403, "explicit_deny");
    }

    // Draft 28: a backend's best-fit conversion to a non-Unicode code page turns these into '/', '.', '\' and '/'.
    [Theory]
    [SecurityCase("P7-22")]
    [InlineData("/api/records/a%EF%BC%8F..%EF%BC%8Fadmin")]
    [InlineData("/api/records/admin%EF%BC%8E")]
    [InlineData("/api/records/a%EF%BC%BC..%EF%BC%BCadmin")]
    [InlineData("/api/records/a%E2%88%95..%E2%88%95admin")]
    [InlineData("/api/records/%EF%BC%8E%EF%BC%8E/records/admin")]
    public async Task LookalikeCharacterIsRejected(string target)
    {
        await gateway.AliasRejectedAsync(target, _admin);
    }
}
