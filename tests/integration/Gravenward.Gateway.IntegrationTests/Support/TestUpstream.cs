using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gravenward.Gateway.IntegrationTests.Support;

/// <summary>
/// A small older system written in the test, for behaviour the samples do not have: a body that stalls after the
/// headers, or a response that starts before the request body has been read. HTTPS (with HTTP/2) when given a
/// certificate.
/// </summary>
internal sealed class TestUpstream : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly Counter _requests;

    private TestUpstream(WebApplication app, Counter requests)
    {
        _app = app;
        _requests = requests;
        Address = new Uri(app.Urls.Single());
    }

    public Uri Address { get; }

    /// <summary>Requests that reached the handler.</summary>
    public int Requests => Volatile.Read(ref _requests.Value);

    public static async Task<TestUpstream> StartAsync(
        RequestDelegate handler,
        CancellationToken cancellationToken,
        X509Certificate2? certificate = null)
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Limits.MaxRequestBodySize = null;
            options.Listen(IPAddress.Loopback, 0, listen =>
            {
                if (certificate is not null)
                {
                    listen.UseHttps(certificate);
                }
            });
        });

        var app = builder.Build();
        var requests = new Counter();
        app.Run(context =>
        {
            Interlocked.Increment(ref requests.Value);
            return handler(context);
        });

        try
        {
            await app.StartAsync(cancellationToken);
            return new TestUpstream(app, requests);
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

    private sealed class Counter
    {
        public int Value;
    }
}
