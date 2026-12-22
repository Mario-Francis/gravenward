using LegacyPermits;
using Microsoft.AspNetCore.Builder;

namespace Gravenward.Testing;

/// <summary>
/// The real LegacyPermits app on Kestrel with free ports: HTTP on 127.0.0.1 and, given certificate files, HTTPS on all
/// interfaces. Needs a ProjectReference to samples/LegacyPermits; link with
/// <c>&lt;Compile Include="..\..\shared\LegacyPermitsServer.cs" Link="Shared/LegacyPermitsServer.cs" /&gt;</c>.
/// </summary>
internal sealed class LegacyPermitsServer : IAsyncDisposable
{
    // Port 0: the system picks a free port. Dynamic ports need an IP address, not localhost.
    private static readonly string[] _arguments = ["--urls", "http://127.0.0.1:0"];

    private readonly WebApplication _app;

    private LegacyPermitsServer(WebApplication app, int httpPort, int? httpsPort)
    {
        _app = app;
        HttpsPort = httpsPort;
        HttpAddress = new UriBuilder(Uri.UriSchemeHttp, "127.0.0.1", httpPort).Uri;
    }

    /// <summary>The HTTP base address, such as <c>http://127.0.0.1:41234/</c>.</summary>
    public Uri HttpAddress { get; }

    /// <summary>The HTTPS port, or null when the server was started without certificates.</summary>
    public int? HttpsPort { get; }

    /// <summary>
    /// The HTTPS base address on <paramref name="host"/> (default <c>localhost</c>, which
    /// <see cref="TestCertificateFiles.CreateForLocalhost"/> covers).
    /// </summary>
    public Uri HttpsAddress(string host = "localhost") =>
        HttpsPort is { } port
            ? new UriBuilder(Uri.UriSchemeHttps, host, port).Uri
            : throw new InvalidOperationException("The server was started without HTTPS.");

    /// <summary>
    /// Starts the app. With <paramref name="certificates"/>, HTTPS is switched on through the same
    /// <c>LEGACY_PERMITS_HTTPS_*</c> variables a deployment uses, with port 0 so the system picks a free one.
    /// </summary>
    public static async Task<LegacyPermitsServer> StartAsync(TestCertificateFiles? certificates, CancellationToken cancellationToken)
    {
        var variables = new Dictionary<string, string>(StringComparer.Ordinal);
        if (certificates is not null)
        {
            variables[PermitsApp.HttpsCertificateVariable] = certificates.CertificatePath;
            variables[PermitsApp.HttpsKeyVariable] = certificates.KeyPath;
            variables[PermitsApp.HttpsPortVariable] = "0";
        }

        var app = PermitsApp.Build(_arguments, name => variables.TryGetValue(name, out var value) ? value : null);
        try
        {
            await app.StartAsync(cancellationToken);

            // Kestrel replaces the configured addresses with the bound ones, real ports included.
            var addresses = app.Urls.Select(url => new Uri(url)).ToList();
            var http = addresses.Single(address => address.Scheme == Uri.UriSchemeHttp);
            var https = addresses.SingleOrDefault(address => address.Scheme == Uri.UriSchemeHttps);
            return new LegacyPermitsServer(app, http.Port, https?.Port);
        }
        catch
        {
            await app.DisposeAsync();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        await _app.StopAsync(CancellationToken.None);
        await _app.DisposeAsync();
    }
}
