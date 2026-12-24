using System.Globalization;
using System.Text;
using Gravenward.SecurityTests.Support;

namespace Gravenward.SecurityTests;

// TST-6 path bypasses sent as raw bytes that are not percent-encoded. Which of them Kestrel lets through follows its
// request line parser and target decoding (ASP.NET Core 10): a raw backslash and raw control bytes other than NUL reach
// the gateway, which rejects them (path_rejected); a raw NUL, any raw byte above 0x7F, and %00 are refused by Kestrel
// with a bare 400 of its own, before the gateway sees the request, so there is no RTE-11 body and no decision entry
// (AUD-1 counts decisions only). Either way nothing is forwarded. Each raw form is also sent percent-encoded, which the
// gateway rejects, except %00. The positive control of each is the plain path's explicit_deny.
public sealed class RawTargetTests(SecurityGateway gateway) : IClassFixture<SecurityGateway>
{
    private const string _admin = "/api/records/admin";

    [Fact]
    [SecurityCase("P7-05")]
    public async Task RawBackslashIsRejectedByTheGateway()
    {
        await gateway.AliasRejectedAsync("/api/records/a\\..\\admin", _admin);
        await gateway.AliasRejectedAsync("/api/records/a%5C..%5Cadmin", _admin);
    }

    // Each row is the raw byte as a Latin-1 character, and the same byte percent-encoded.
    [Theory]
    [SecurityCase("P7-15")]
    [InlineData("\u0001", "%01")]
    [InlineData("\u0009", "%09")]
    [InlineData("\u001F", "%1F")]
    [InlineData("\u007F", "%7F")]
    public async Task RawControlByteIsRejectedByTheGateway(string raw, string encoded)
    {
        var target = Encoding.Latin1.GetBytes(_admin + raw);

        await gateway.DeniedAsync(RawRequest.GetBytes(target, gateway.Token()), 400, "path_rejected");
        await gateway.AliasRejectedAsync(_admin + encoded, _admin);
    }

    // Kestrel refuses a NUL in either form itself: the raw target becomes a string that may hold no NUL, and so does
    // the path after %00 is decoded.
    [Fact]
    [SecurityCase("P7-15")]
    public async Task RawNullIsRefusedByKestrel()
    {
        var rawNull = Encoding.Latin1.GetBytes(_admin + "\0");

        await gateway.KestrelRefusedAsync(RawRequest.GetBytes(rawNull, gateway.Token()));
        await gateway.KestrelRefusedAsync(RawRequest.Get(_admin + "%00", gateway.Token()));
    }

    // Kestrel reads a request target as ASCII only.
    [Theory]
    [SecurityCase("P7-16")]
    [InlineData("/api/records/admin\u00FF", "/api/records/admin%FF")]
    [InlineData("/api/records/a/\u00C0\u00AE\u00C0\u00AE/admin", "/api/records/a/%C0%AE%C0%AE/admin")]
    [InlineData("/api/records/a/\u00E0\u0080\u00AE\u00E0\u0080\u00AE/admin", "/api/records/a/%E0%80%AE%E0%80%AE/admin")]
    public async Task RawInvalidUtf8IsRefusedByKestrel(string raw, string encoded)
    {
        await gateway.KestrelRefusedAsync(RawRequest.GetBytes(Encoding.Latin1.GetBytes(raw), gateway.Token()));
        await gateway.AliasRejectedAsync(encoded, _admin);
    }

    [Theory]
    [SecurityCase("P7-22")]
    [InlineData("/api/records/a\uFF0F..\uFF0Fadmin")]
    [InlineData("/api/records/admin\uFF0E")]
    [InlineData("/api/records/a\uFF3C..\uFF3Cadmin")]
    [InlineData("/api/records/a\u2215..\u2215admin")]
    public async Task RawLookalikeIsRefusedByKestrel(string path)
    {
        await gateway.KestrelRefusedAsync(RawRequest.GetBytes(Encoding.UTF8.GetBytes(path), gateway.Token()));
        await gateway.AliasRejectedAsync(Encode(path), _admin);
    }

    // Section 6.4 (Draft 29), as raw UTF-8 bytes.
    [Theory]
    [SecurityCase("P7-23")]
    [InlineData("/api/records/admin\uFF1A\uFF1A$DATA")]
    [InlineData("/api/records/\uFF41dmin")]
    [InlineData("/api/records/a\u00A5..\u00A5admin")]
    [InlineData("/api/records/admin\u2024")]
    public async Task RawBestFitLookalikeIsRefusedByKestrel(string path)
    {
        await gateway.KestrelRefusedAsync(RawRequest.GetBytes(Encoding.UTF8.GetBytes(path), gateway.Token()));
        await gateway.AliasRejectedAsync(Encode(path), _admin);
    }

    [Theory]
    [SecurityCase("P7-24")]
    [InlineData("/api/records/admin\u00A0")]
    [InlineData("/api/records/admin\u3000")]
    public async Task RawSpaceSeparatorIsRefusedByKestrel(string path)
    {
        await gateway.KestrelRefusedAsync(RawRequest.GetBytes(Encoding.UTF8.GetBytes(path), gateway.Token()));
        await gateway.AliasRejectedAsync(Encode(path), _admin);
    }

    private static string Encode(string path)
    {
        var encoded = new StringBuilder();
        foreach (var b in Encoding.UTF8.GetBytes(path))
        {
            if (b < 0x80)
            {
                encoded.Append((char)b);
            }
            else
            {
                encoded.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
            }
        }

        return encoded.ToString();
    }
}
