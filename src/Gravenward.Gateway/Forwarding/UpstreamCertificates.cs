using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Gravenward.Gateway.Forwarding;

/// <summary>RTE-7: the server certificate check for an upstream with <c>upstream_ca_file</c>.</summary>
internal static class UpstreamCertificates
{
    private const string _serverAuthenticationOid = "1.3.6.1.5.5.7.3.1";

    /// <summary>
    /// The host name check and the presence of a certificate stay with the platform; the chain must end at one of
    /// <paramref name="authorities"/> and nowhere else. Revocation is not checked: a private CA often publishes no list.
    /// </summary>
    public static bool IsTrusted(
        X509Certificate2Collection authorities,
        X509Certificate? certificate,
        X509Chain? presentedChain,
        SslPolicyErrors errors)
    {
        ArgumentNullException.ThrowIfNull(authorities);
        const SslPolicyErrors platformChecks = SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable;
        if (certificate is null || (errors & platformChecks) != SslPolicyErrors.None)
        {
            return false;
        }

        using var chain = new X509Chain();
        var policy = chain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.AddRange(authorities);
        policy.RevocationMode = X509RevocationMode.NoCheck;
        policy.ApplicationPolicy.Add(new Oid(_serverAuthenticationOid));
        if (presentedChain is not null)
        {
            // Intermediates the server sent.
            policy.ExtraStore.AddRange(presentedChain.ChainPolicy.ExtraStore);
        }

        if (certificate is X509Certificate2 leaf)
        {
            return chain.Build(leaf);
        }

        using var copy = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        return chain.Build(copy);
    }

    /// <summary>Every certificate in the PEM file. The policy loader already checked that it parses.</summary>
    public static X509Certificate2Collection Load(string path)
    {
        var authorities = new X509Certificate2Collection();
        authorities.ImportFromPemFile(path);
        return authorities;
    }
}
