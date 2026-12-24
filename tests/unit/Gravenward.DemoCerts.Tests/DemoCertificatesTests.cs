using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Gravenward.Testing;

namespace Gravenward.DemoCerts.Tests;

// T18, RTE-7: the Compose demo's throwaway CA. A first run writes a pair that verifies against ca.pem, with no CA key
// anywhere; a later run keeps a pair that still verifies with more than a day left, and replaces any other.
public sealed class DemoCertificatesTests : IDisposable
{
    private const string _dnsName = "legacy-permits";

    // The CA's validity starts five minutes before it is made, and the test's clock was read before that.
    private static readonly TimeSpan _slack = TimeSpan.FromMinutes(10);

    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("gravenward-democerts-");

    public DemoCertificatesTests()
    {
        AuthorityFolder = Path.Combine(_root.FullName, "ca");
        TlsFolder = Path.Combine(_root.FullName, "tls");
    }

    private string AuthorityFolder { get; }

    private string TlsFolder { get; }

    private string AuthorityPath => Path.Combine(AuthorityFolder, DemoCertificates.AuthorityFile);

    private string CertificatePath => Path.Combine(TlsFolder, DemoCertificates.CertificateFile);

    private string KeyPath => Path.Combine(TlsFolder, DemoCertificates.KeyFile);

    public void Dispose()
    {
        _root.Delete(recursive: true);
        GC.SuppressFinalize(this);
    }

    [Fact]
    public void FirstRunWritesAServerCertificateThatVerifiesAgainstTheCa()
    {
        var now = DateTimeOffset.UtcNow;

        var (notAfter, written) = DemoCertificates.Ensure(AuthorityFolder, TlsFolder, _dnsName, now);

        Assert.True(written);
        using var authority = X509CertificateLoader.LoadCertificateFromFile(AuthorityPath);
        using var server = X509Certificate2.CreateFromPemFile(CertificatePath, KeyPath);
        Assert.True(TestCertificates.IsTrustedBy(authority, server, SslPolicyErrors.None));
        Assert.True(server.MatchesHostname(_dnsName, allowWildcards: false, allowCommonName: false));
        Assert.False(server.MatchesHostname("other-host", allowWildcards: false, allowCommonName: false));
        Assert.Equal(new DateTimeOffset(server.NotAfter), notAfter);
        Assert.InRange(notAfter - now, TimeSpan.FromDays(30) - _slack, TimeSpan.FromDays(30) + _slack);
        using var publicKey = server.GetECDsaPublicKey();
        Assert.Equal(256, publicKey?.KeySize);
    }

    [Fact]
    public void NoFileHoldsTheCaKey()
    {
        DemoCertificates.Ensure(AuthorityFolder, TlsFolder, _dnsName, DateTimeOffset.UtcNow);

        Assert.Equal(DemoCertificates.AuthorityFile, FileNames(AuthorityFolder));
        Assert.Equal($"{DemoCertificates.KeyFile},{DemoCertificates.CertificateFile}", FileNames(TlsFolder));
        Assert.DoesNotContain("PRIVATE KEY", File.ReadAllText(AuthorityPath), StringComparison.Ordinal);
        Assert.DoesNotContain("PRIVATE KEY", File.ReadAllText(CertificatePath), StringComparison.Ordinal);
        Assert.Contains("-----BEGIN PRIVATE KEY-----", File.ReadAllText(KeyPath), StringComparison.Ordinal);
        using var authority = X509CertificateLoader.LoadCertificateFromFile(AuthorityPath);
        Assert.False(authority.HasPrivateKey);
    }

    [Fact]
    public void KeyIsReadableByItsOwnerOnly()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("Unix file modes.");
        }
        else
        {
            DemoCertificates.Ensure(AuthorityFolder, TlsFolder, _dnsName, DateTimeOffset.UtcNow);

            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(KeyPath));
            Assert.True(File.GetUnixFileMode(AuthorityPath).HasFlag(UnixFileMode.OtherRead));
            Assert.True(File.GetUnixFileMode(CertificatePath).HasFlag(UnixFileMode.OtherRead));
        }
    }

    [Fact]
    public void LaterRunKeepsAPairThatStillVerifies()
    {
        var now = DateTimeOffset.UtcNow;
        var (firstNotAfter, _) = DemoCertificates.Ensure(AuthorityFolder, TlsFolder, _dnsName, now);
        var before = Snapshot();

        var (notAfter, written) = DemoCertificates.Ensure(AuthorityFolder, TlsFolder, _dnsName, now.AddDays(28));

        Assert.False(written);
        Assert.Equal(firstNotAfter, notAfter);
        Assert.Equal(before, Snapshot());
    }

    [Fact]
    public void PairWithADayOrLessLeftIsReplacedWithANewCa()
    {
        var now = DateTimeOffset.UtcNow;
        DemoCertificates.Ensure(AuthorityFolder, TlsFolder, _dnsName, now);
        var before = Snapshot();

        var (_, written) = DemoCertificates.Ensure(AuthorityFolder, TlsFolder, _dnsName, now.AddDays(29.5));

        Assert.True(written);
        AssertAllReplaced(before);
    }

    [Fact]
    public void ServerCertificateFromAnotherCaIsReplaced()
    {
        DemoCertificates.Ensure(AuthorityFolder, TlsFolder, _dnsName, DateTimeOffset.UtcNow);
        using (var other = TestCertificates.CreateAuthority("Other CA", TimeSpan.FromDays(30)))
        {
            File.WriteAllText(AuthorityPath, other.ExportCertificatePem());
        }

        AssertReplacedOnNextRun();
    }

    [Fact]
    public void KeyThatIsNotTheCertificatesIsReplaced()
    {
        DemoCertificates.Ensure(AuthorityFolder, TlsFolder, _dnsName, DateTimeOffset.UtcNow);
        using (var authority = TestCertificates.CreateAuthority("Other CA", TimeSpan.FromDays(30)))
        using (var other = TestCertificates.CreateServerCertificate(authority, [_dnsName], []))
        {
            TestCertificates.WritePrivateKeyPem(other, KeyPath);
        }

        AssertReplacedOnNextRun();
    }

    [Fact]
    public void CertificateForAnotherNameIsReplaced()
    {
        var (_, written) = DemoCertificates.Ensure(AuthorityFolder, TlsFolder, "other-host", DateTimeOffset.UtcNow);
        Assert.True(written);

        AssertReplacedOnNextRun();
        using var server = X509Certificate2.CreateFromPemFile(CertificatePath, KeyPath);
        Assert.True(server.MatchesHostname(_dnsName, allowWildcards: false, allowCommonName: false));
    }

    [Theory]
    [InlineData(DemoCertificates.AuthorityFile)]
    [InlineData(DemoCertificates.CertificateFile)]
    [InlineData(DemoCertificates.KeyFile)]
    public void MissingOrDamagedFileIsReplaced(string name)
    {
        DemoCertificates.Ensure(AuthorityFolder, TlsFolder, _dnsName, DateTimeOffset.UtcNow);
        var path = name == DemoCertificates.AuthorityFile ? AuthorityPath : Path.Combine(TlsFolder, name);
        File.WriteAllText(path, "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n");

        AssertReplacedOnNextRun();

        File.Delete(path);
        AssertReplacedOnNextRun();
    }

    private void AssertReplacedOnNextRun()
    {
        var before = Snapshot();

        var (_, written) = DemoCertificates.Ensure(AuthorityFolder, TlsFolder, _dnsName, DateTimeOffset.UtcNow);

        Assert.True(written);
        AssertAllReplaced(before);
        using var authority = X509CertificateLoader.LoadCertificateFromFile(AuthorityPath);
        using var server = X509Certificate2.CreateFromPemFile(CertificatePath, KeyPath);
        Assert.True(TestCertificates.IsTrustedBy(authority, server, SslPolicyErrors.None));
    }

    private void AssertAllReplaced(IReadOnlyDictionary<string, string> before)
    {
        var after = Snapshot();
        Assert.Equal(3, after.Count);
        foreach (var (path, text) in after)
        {
            Assert.NotEqual(before.GetValueOrDefault(path), text);
        }
    }

    private Dictionary<string, string> Snapshot()
    {
        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var path in new[] { AuthorityPath, CertificatePath, KeyPath })
        {
            if (File.Exists(path))
            {
                files[path] = File.ReadAllText(path);
            }
        }

        return files;
    }

    private static string FileNames(string folder) =>
        string.Join(
            ",",
            Directory.EnumerateFiles(folder).Select(path => Path.GetFileName(path)).Order(StringComparer.Ordinal));
}
