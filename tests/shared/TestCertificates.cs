using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Gravenward.Testing;

/// <summary>
/// Throwaway certificates made in memory at test time, for HTTPS to an upstream (RTE-7). No private key is ever kept in
/// the repo. Link this file into a test project with
/// <c>&lt;Compile Include="..\..\shared\TestCertificates.cs" Link="Shared/TestCertificates.cs" /&gt;</c>.
/// </summary>
internal static class TestCertificates
{
    private const string _serverAuthenticationOid = "1.3.6.1.5.5.7.3.1";

    /// <summary>
    /// A self-signed CA (ECDSA P-256), valid from five minutes ago for <paramref name="validity"/> (one day when not
    /// given). The result has its private key.
    /// </summary>
    public static X509Certificate2 CreateAuthority(string commonName, TimeSpan? validity = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(new X500DistinguishedName("CN=" + commonName), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(X509BasicConstraintsExtension.CreateForCertificateAuthority(pathLengthConstraint: 0));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

        var now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddMinutes(-5), now + (validity ?? TimeSpan.FromDays(1)));
    }

    /// <summary>
    /// A server certificate (ECDSA P-256, server authentication) signed by <paramref name="authority"/>, with the given
    /// DNS names and IP addresses as subject alternative names. The result has its private key.
    /// </summary>
    public static X509Certificate2 CreateServerCertificate(
        X509Certificate2 authority,
        IReadOnlyCollection<string> dnsNames,
        IReadOnlyCollection<IPAddress> ipAddresses)
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentNullException.ThrowIfNull(dnsNames);
        ArgumentNullException.ThrowIfNull(ipAddresses);
        if (dnsNames.Count == 0 && ipAddresses.Count == 0)
        {
            throw new ArgumentException("Give at least one DNS name or IP address.", nameof(dnsNames));
        }

        var alternativeNames = new SubjectAlternativeNameBuilder();
        foreach (var dnsName in dnsNames)
        {
            alternativeNames.AddDnsName(dnsName);
        }

        foreach (var ipAddress in ipAddresses)
        {
            alternativeNames.AddIpAddress(ipAddress);
        }

        // Clients match the host against the subject alternative names only, so the common name is just a label.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(new X500DistinguishedName("CN=Gravenward Test Server"), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(X509BasicConstraintsExtension.CreateForEndEntity());
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(_serverAuthenticationOid) }, critical: false));
        request.CertificateExtensions.Add(alternativeNames.Build());
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(authority, includeKeyIdentifier: true, includeIssuerAndSerial: false));

        // A positive 128-bit serial number.
        var serialNumber = RandomNumberGenerator.GetBytes(16);
        serialNumber[0] &= 0x7F;

        // The CA's own validity, so the server certificate never outlives its issuer (Create refuses that).
        var notBefore = new DateTimeOffset(authority.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        var notAfter = new DateTimeOffset(authority.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        using var withoutKey = request.Create(authority, notBefore, notAfter, serialNumber);
        return withoutKey.CopyWithPrivateKey(key);
    }

    /// <summary>Writes the certificate (no private key) as PEM.</summary>
    public static void WriteCertificatePem(X509Certificate2 certificate, string path)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        File.WriteAllText(path, certificate.ExportCertificatePem());
    }

    /// <summary>Writes the certificate's ECDSA private key as unencrypted PKCS#8 PEM, readable by the owner only on Unix.</summary>
    public static void WritePrivateKeyPem(X509Certificate2 certificate, string path)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        using var key = certificate.GetECDsaPrivateKey()
            ?? throw new ArgumentException("The certificate has no ECDSA private key.", nameof(certificate));
        File.WriteAllText(path, key.ExportPkcs8PrivateKeyPem());
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    /// <summary>
    /// The server certificate check a client of the upstream should make: the platform's host name check stays, and the
    /// chain must end at <paramref name="authority"/> and nowhere else (not the system store). Revocation is not checked
    /// because a throwaway CA publishes no revocation list.
    /// </summary>
    public static bool IsTrustedBy(X509Certificate2 authority, X509Certificate2? certificate, SslPolicyErrors errors)
    {
        ArgumentNullException.ThrowIfNull(authority);
        if (certificate is null)
        {
            return false;
        }

        // The platform reports chain errors because it checked against the system store; only those are rechecked here.
        if ((errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None)
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(authority);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(_serverAuthenticationOid));
        return chain.Build(certificate);
    }

    /// <summary>An <see cref="HttpClient"/> that trusts only <paramref name="authority"/> for HTTPS.</summary>
    public static HttpClient CreateHttpClient(X509Certificate2 authority, Uri baseAddress)
    {
        ArgumentNullException.ThrowIfNull(authority);
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, certificate, _, errors) => IsTrustedBy(authority, certificate, errors),
        };
        return new HttpClient(handler, disposeHandler: true) { BaseAddress = baseAddress };
    }
}

/// <summary>
/// A test CA, a server certificate it signed and a second, unrelated CA (for "wrong CA" tests), with PEM copies in a new
/// temp folder that is deleted on dispose.
/// </summary>
internal sealed class TestCertificateFiles : IDisposable
{
    private static readonly string[] _localhostNames = ["localhost"];
    private static readonly IPAddress[] _loopbackAddresses = [IPAddress.Loopback, IPAddress.IPv6Loopback];

    private TestCertificateFiles(
        string folder,
        X509Certificate2 authority,
        X509Certificate2 otherAuthority,
        X509Certificate2 serverCertificate)
    {
        Folder = folder;
        Authority = authority;
        OtherAuthority = otherAuthority;
        ServerCertificate = serverCertificate;
        AuthorityPath = Path.Combine(folder, "ca.pem");
        OtherAuthorityPath = Path.Combine(folder, "other-ca.pem");
        CertificatePath = Path.Combine(folder, "server.pem");
        KeyPath = Path.Combine(folder, "server-key.pem");
    }

    public string Folder { get; }

    /// <summary>The CA that signed <see cref="ServerCertificate"/>. Has its private key.</summary>
    public X509Certificate2 Authority { get; }

    /// <summary>A CA that signed nothing here.</summary>
    public X509Certificate2 OtherAuthority { get; }

    public X509Certificate2 ServerCertificate { get; }

    /// <summary>PEM of <see cref="Authority"/>, certificate only: what an <c>upstream_ca_file</c> holds.</summary>
    public string AuthorityPath { get; }

    /// <summary>PEM of <see cref="OtherAuthority"/>, certificate only.</summary>
    public string OtherAuthorityPath { get; }

    /// <summary>PEM of <see cref="ServerCertificate"/>, certificate only: for <c>LEGACY_PERMITS_HTTPS_CERT</c>.</summary>
    public string CertificatePath { get; }

    /// <summary>PEM of the server's private key: for <c>LEGACY_PERMITS_HTTPS_KEY</c>.</summary>
    public string KeyPath { get; }

    /// <summary>Makes the certificates for the given names and writes the PEM files.</summary>
    public static TestCertificateFiles Create(IReadOnlyCollection<string> dnsNames, IReadOnlyCollection<IPAddress> ipAddresses)
    {
        var folder = Directory.CreateTempSubdirectory("gravenward-tls-").FullName;
        var authority = TestCertificates.CreateAuthority("Gravenward Test CA");
        var otherAuthority = TestCertificates.CreateAuthority("Gravenward Other Test CA");
        var serverCertificate = TestCertificates.CreateServerCertificate(authority, dnsNames, ipAddresses);
        var files = new TestCertificateFiles(folder, authority, otherAuthority, serverCertificate);
        try
        {
            TestCertificates.WriteCertificatePem(authority, files.AuthorityPath);
            TestCertificates.WriteCertificatePem(otherAuthority, files.OtherAuthorityPath);
            TestCertificates.WriteCertificatePem(serverCertificate, files.CertificatePath);
            TestCertificates.WritePrivateKeyPem(serverCertificate, files.KeyPath);
            return files;
        }
        catch
        {
            files.Dispose();
            throw;
        }
    }

    /// <summary>For <c>localhost</c>, <c>127.0.0.1</c> and <c>::1</c>.</summary>
    public static TestCertificateFiles CreateForLocalhost() =>
        Create(_localhostNames, _loopbackAddresses);

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        Authority.Dispose();
        OtherAuthority.Dispose();
        ServerCertificate.Dispose();
        try
        {
            Directory.Delete(Folder, recursive: true);
        }
        catch (IOException)
        {
            // Best effort: a leftover temp folder must not fail the test.
        }
        catch (UnauthorizedAccessException)
        {
            // Best effort, as above.
        }
    }
}
