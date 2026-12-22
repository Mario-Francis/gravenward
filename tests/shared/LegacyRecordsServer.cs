using LegacyRecords;
using Microsoft.AspNetCore.Builder;

namespace Gravenward.Testing;

/// <summary>
/// The real LegacyRecords app on Kestrel with a free HTTP port on 127.0.0.1. Needs a ProjectReference to
/// samples/LegacyRecords; link with
/// <c>&lt;Compile Include="..\..\shared\LegacyRecordsServer.cs" Link="Shared/LegacyRecordsServer.cs" /&gt;</c>.
/// </summary>
internal sealed class LegacyRecordsServer : IAsyncDisposable
{
    // Port 0: the system picks a free port. Dynamic ports need an IP address, not localhost.
    private static readonly string[] _arguments = ["--urls", "http://127.0.0.1:0"];

    private readonly WebApplication _app;

    private LegacyRecordsServer(WebApplication app, Uri address)
    {
        _app = app;
        Address = address;
    }

    /// <summary>The base address, such as <c>http://127.0.0.1:41234/</c>.</summary>
    public Uri Address { get; }

    public static async Task<LegacyRecordsServer> StartAsync(CancellationToken cancellationToken)
    {
        var app = RecordsApp.Build(_arguments);
        try
        {
            await app.StartAsync(cancellationToken);

            // Kestrel replaces the configured address with the bound one, real port included.
            return new LegacyRecordsServer(app, new Uri(app.Urls.Single()));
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
