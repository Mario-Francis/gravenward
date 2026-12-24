using System.Globalization;
using System.Security.Cryptography;
using Gravenward.DemoCerts;

// Usage: Gravenward.DemoCerts <ca-folder> <tls-folder> <dns-name>
// T18, RTE-7: the certs service of deploy/compose. Writes ca.pem to <ca-folder> (the gateway's upstream_ca_file) and
// server.pem and server-key.pem to <tls-folder> (LegacyPermits' HTTPS), unless they already hold a pair for
// <dns-name> that verifies and has more than a day left. Prints what it did, never a key. Exit codes: 0 done, 1 the
// files cannot be read or written, 2 usage.
if (args.Length != 3 || args.Any(string.IsNullOrWhiteSpace))
{
    Console.Error.WriteLine("usage: Gravenward.DemoCerts <ca-folder> <tls-folder> <dns-name>");
    return 2;
}

try
{
    var (notAfter, written) = DemoCertificates.Ensure(args[0], args[1], args[2], DateTimeOffset.UtcNow);
    var until = notAfter.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
    Console.WriteLine(written
        ? $"wrote a new throwaway CA and a server certificate for {args[2]}, valid until {until}"
        : $"kept the CA and server certificate for {args[2]}, valid until {until}");
    return 0;
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
{
    Console.Error.WriteLine("demo certificates: " + ex.Message);
    return 1;
}
