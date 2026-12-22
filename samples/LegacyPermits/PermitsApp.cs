using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace LegacyPermits;

/// <summary>
/// Builds the LegacyPermits app. Plain HTTP always; HTTPS as well when <see cref="HttpsCertificateVariable"/> and
/// <see cref="HttpsKeyVariable"/> are both set, so the gateway's upstream TLS can be tested against it (RTE-7).
/// </summary>
public static class PermitsApp
{
    public const string HttpsCertificateVariable = "LEGACY_PERMITS_HTTPS_CERT";
    public const string HttpsKeyVariable = "LEGACY_PERMITS_HTTPS_KEY";
    public const string HttpsPortVariable = "LEGACY_PERMITS_HTTPS_PORT";
    public const int DefaultHttpsPort = 8443;

    // Kestrel's own address when no URL or port is configured.
    private const string _kestrelDefaultUrl = "http://localhost:5000";

    /// <summary>
    /// Builds and runs the app until it stops. Returns 1, with the reason on <paramref name="stderr"/>, when the HTTPS
    /// settings are wrong.
    /// </summary>
    public static async Task<int> RunAsync(string[] args, Func<string, string?> environment, TextWriter stderr)
    {
        ArgumentNullException.ThrowIfNull(stderr);

        WebApplication app;
        try
        {
            app = Build(args, environment);
        }
        catch (PermitsStartupException exception)
        {
            await stderr.WriteLineAsync("legacy-permits: " + exception.Message).ConfigureAwait(false);
            return 1;
        }

        await using (app.ConfigureAwait(false))
        {
            await app.RunAsync().ConfigureAwait(false);
        }

        return 0;
    }

    /// <summary>
    /// Builds the app. <paramref name="environment"/> looks up the <c>LEGACY_PERMITS_HTTPS_*</c> variables; the
    /// framework still reads its own settings (such as <c>ASPNETCORE_URLS</c>) the usual way.
    /// </summary>
    /// <exception cref="PermitsStartupException">The HTTPS variables are incomplete or the files cannot be loaded.</exception>
    public static WebApplication Build(string[] args, Func<string, string?> environment)
    {
        ArgumentNullException.ThrowIfNull(environment);

        // Settings and files are checked before anything is built, so a bad setting leaves nothing running.
        var https = HttpsSettings.Read(environment);
        var certificate = https is null ? null : HttpsCertificate.Load(https);

        var builder = WebApplication.CreateBuilder(args);

        // Keep the framework's per-request lines (they include the full URL) out of the log.
        builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);

        if (https is not null)
        {
            AddHttpsAddress(builder.WebHost, builder.Configuration, https.Port);
        }

        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Limits.MaxRequestBodySize = PermitService.MaxBodyBytes;
            if (certificate is not null)
            {
                options.ConfigureHttpsDefaults(defaults =>
                {
                    defaults.ServerCertificate = certificate.Leaf;
                    defaults.ServerCertificateChain = certificate.Chain;
                });
            }
        });

        builder.Services.AddSingleton<PermitStore>();
        builder.Services.AddSingleton<PermitService>();

        var app = builder.Build();

        // Other methods on this path get 405 from routing.
        app.MapPost(PermitService.Path, (HttpContext context, PermitService service) => service.HandleAsync(context));

        if (certificate is not null)
        {
            app.Lifetime.ApplicationStopped.Register(certificate.Dispose);
        }

        return app;
    }

    // Adds the HTTPS address next to the HTTP addresses already configured, in the setting the host reads first, so
    // they stay exactly as they were. Endpoints set in code with Listen would make Kestrel drop the configured URLs.
    private static void AddHttpsAddress(ConfigureWebHostBuilder webHost, ConfigurationManager configuration, int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);

        var urls = configuration[WebHostDefaults.ServerUrlsKey];
        if (!string.IsNullOrWhiteSpace(urls))
        {
            webHost.UseUrls(urls + ";https://*:" + portText);
        }
        else if (!string.IsNullOrWhiteSpace(configuration[WebHostDefaults.HttpPortsKey]))
        {
            // ASPNETCORE_HTTP_PORTS, as the container image sets it.
            webHost.UseSetting(WebHostDefaults.HttpsPortsKey, portText);
        }
        else
        {
            webHost.UseUrls(_kestrelDefaultUrl + ";https://*:" + portText);
        }
    }

    private sealed record HttpsSettings(string CertificatePath, string KeyPath, int Port)
    {
        public static HttpsSettings? Read(Func<string, string?> environment)
        {
            var certificatePath = Value(environment, HttpsCertificateVariable);
            var keyPath = Value(environment, HttpsKeyVariable);

            if (certificatePath is null && keyPath is null)
            {
                return null;
            }

            if (certificatePath is null || keyPath is null)
            {
                var (present, absent) = certificatePath is null
                    ? (HttpsKeyVariable, HttpsCertificateVariable)
                    : (HttpsCertificateVariable, HttpsKeyVariable);
                throw new PermitsStartupException($"{present} is set but {absent} is not. Set both to turn on HTTPS, or neither.");
            }

            var port = DefaultHttpsPort;
            if (Value(environment, HttpsPortVariable) is { } portText
                && (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out port) || port > 65535))
            {
                throw new PermitsStartupException($"{HttpsPortVariable} must be a port number from 0 to 65535.");
            }

            return new HttpsSettings(certificatePath, keyPath, port);
        }

        private static string? Value(Func<string, string?> environment, string name)
        {
            var value = environment(name);
            return string.IsNullOrWhiteSpace(value) ? null : value;
        }
    }

    private sealed class HttpsCertificate(X509Certificate2 leaf, X509Certificate2Collection chain) : IDisposable
    {
        public X509Certificate2 Leaf { get; } = leaf;

        // Every certificate in the file, so intermediates are sent too.
        public X509Certificate2Collection Chain { get; } = chain;

        public static HttpsCertificate Load(HttpsSettings settings)
        {
            X509Certificate2? leaf = null;
            var chain = new X509Certificate2Collection();
            try
            {
                leaf = PersistKeyOnWindows(X509Certificate2.CreateFromPemFile(settings.CertificatePath, settings.KeyPath));
                chain.ImportFromPemFile(settings.CertificatePath);
                return new HttpsCertificate(leaf, chain);
            }
            // A key that does not match the certificate gives ArgumentException.
            catch (Exception exception) when (exception is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException)
            {
                leaf?.Dispose();
                DisposeAll(chain);
                throw new PermitsStartupException(
                    $"could not load the HTTPS certificate from {HttpsCertificateVariable} and {HttpsKeyVariable}: {exception.Message}",
                    exception);
            }
        }

        public void Dispose()
        {
            Leaf.Dispose();
            DisposeAll(Chain);
        }

        // Windows TLS cannot use the ephemeral key a PEM load gives; a PKCS#12 round trip stores it.
        private static X509Certificate2 PersistKeyOnWindows(X509Certificate2 certificate)
        {
            if (!OperatingSystem.IsWindows())
            {
                return certificate;
            }

            using (certificate)
            {
                return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), password: null);
            }
        }

        private static void DisposeAll(X509Certificate2Collection certificates)
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }
}

/// <summary>A setting stops LegacyPermits from starting. The message names the setting and is safe to print.</summary>
public sealed class PermitsStartupException : Exception
{
    public PermitsStartupException()
    {
    }

    public PermitsStartupException(string message)
        : base(message)
    {
    }

    public PermitsStartupException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
