using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Gravenward.Testing;

namespace Gravenward.DemoCerts;

/// <summary>
/// The Compose demo's throwaway CA and the LegacyPermits server certificate it signs (RTE-7): ECDSA P-256, valid for
/// <see cref="Validity"/>. The CA's certificate goes to one folder (the gateway's <c>upstream_ca_file</c>), the server
/// certificate and its key to another (LegacyPermits). The CA's private key exists only in memory while the pair is
/// made, so no file can sign another certificate, and a pair that needs replacing gets a new CA too.
/// </summary>
internal static class DemoCertificates
{
    public const string AuthorityFile = "ca.pem";
    public const string CertificateFile = "server.pem";
    public const string KeyFile = "server-key.pem";

    public static readonly TimeSpan Validity = TimeSpan.FromDays(30);

    /// <summary>A pair with less than this left is replaced, so a demo started today still runs tomorrow.</summary>
    public static readonly TimeSpan MinimumRemaining = TimeSpan.FromDays(1);

    private const UnixFileMode _ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode _readable = _ownerOnly | UnixFileMode.GroupRead | UnixFileMode.OtherRead;

    /// <summary>
    /// Keeps the files when they hold a usable pair for <paramref name="dnsName"/> at <paramref name="now"/>; otherwise
    /// writes a new CA and server certificate. Folders that do not exist are created.
    /// </summary>
    /// <returns>The server certificate's expiry, and whether a new pair was written.</returns>
    public static (DateTimeOffset NotAfter, bool Written) Ensure(
        string authorityFolder, string tlsFolder, string dnsName, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrEmpty(authorityFolder);
        ArgumentException.ThrowIfNullOrEmpty(tlsFolder);
        ArgumentException.ThrowIfNullOrEmpty(dnsName);

        if (UsableUntil(authorityFolder, tlsFolder, dnsName, now) is { } notAfter)
        {
            return (notAfter, false);
        }

        Directory.CreateDirectory(authorityFolder);
        Directory.CreateDirectory(tlsFolder);
        using var authority = TestCertificates.CreateAuthority("Gravenward Demo CA (throwaway)", Validity);
        using var server = TestCertificates.CreateServerCertificate(authority, [dnsName], []);
        using var key = server.GetECDsaPrivateKey()
            ?? throw new InvalidOperationException("The new server certificate has no private key.");

        // The key first and the CA last: a run cut short leaves files that do not verify together, so the next run
        // makes a new pair rather than keeping a half-written one.
        WriteReplacing(Path.Combine(tlsFolder, KeyFile), key.ExportPkcs8PrivateKeyPem(), _ownerOnly);
        WriteReplacing(Path.Combine(tlsFolder, CertificateFile), server.ExportCertificatePem(), _readable);
        WriteReplacing(Path.Combine(authorityFolder, AuthorityFile), authority.ExportCertificatePem(), _readable);
        return (new DateTimeOffset(server.NotAfter), true);
    }

    /// <summary>
    /// The server certificate's expiry when the three files hold a CA certificate, a server certificate for
    /// <paramref name="dnsName"/> that it signed, and that certificate's key, each valid at <paramref name="now"/> for
    /// at least <see cref="MinimumRemaining"/> more; otherwise null.
    /// </summary>
    internal static DateTimeOffset? UsableUntil(
        string authorityFolder, string tlsFolder, string dnsName, DateTimeOffset now)
    {
        var authorityPath = Path.Combine(authorityFolder, AuthorityFile);
        var certificatePath = Path.Combine(tlsFolder, CertificateFile);
        var keyPath = Path.Combine(tlsFolder, KeyFile);
        if (!File.Exists(authorityPath) || !File.Exists(certificatePath) || !File.Exists(keyPath))
        {
            return null;
        }

        var authorities = new X509Certificate2Collection();
        try
        {
            authorities.ImportFromPemFile(authorityPath);
            if (authorities.Count != 1 || authorities[0].HasPrivateKey || !IsAuthority(authorities[0]))
            {
                return null;
            }

            // Fails when the key is not the certificate's.
            using var server = X509Certificate2.CreateFromPemFile(certificatePath, keyPath);
            if (!server.MatchesHostname(dnsName, allowWildcards: false, allowCommonName: false)
                || !IsCurrent(authorities[0], now)
                || !IsCurrent(server, now)
                || !TestCertificates.IsTrustedBy(authorities[0], server, SslPolicyErrors.None))
            {
                return null;
            }

            return new DateTimeOffset(server.NotAfter);
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException or IOException)
        {
            return null;
        }
        finally
        {
            foreach (var certificate in authorities)
            {
                certificate.Dispose();
            }
        }
    }

    private static bool IsAuthority(X509Certificate2 certificate) =>
        certificate.Extensions.OfType<X509BasicConstraintsExtension>()
            .Any(constraints => constraints.CertificateAuthority);

    private static bool IsCurrent(X509Certificate2 certificate, DateTimeOffset now) =>
        new DateTimeOffset(certificate.NotBefore) <= now
        && new DateTimeOffset(certificate.NotAfter) - now > MinimumRemaining;

    // A file in the same folder, then a rename over the old one, so a reader never sees half a file.
    private static void WriteReplacing(string path, string pem, UnixFileMode mode)
    {
        var folder = Path.GetDirectoryName(Path.GetFullPath(path))!;
        var temporary = Path.Combine(folder, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = mode;
        }

        try
        {
            using (var stream = new FileStream(temporary, options))
            using (var writer = new StreamWriter(stream))
            {
                // Whatever the umask: the key for its owner only, the certificates for anyone.
                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(stream.SafeFileHandle, mode);
                }

                writer.Write(pem);
                writer.Flush();
                stream.Flush(flushToDisk: true);
            }

            File.Move(temporary, path, overwrite: true);
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }
    }
}
