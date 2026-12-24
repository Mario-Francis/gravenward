using System.Collections.Concurrent;
using System.IO.Compression;
using System.Threading.Channels;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Gravenward.Gateway.Tests.Support;

/// <summary>
/// An OTLP/HTTP collector on a free loopback port that keeps the body of each request it receives and answers 200 with
/// an empty export response, for logs, traces and metrics alike. A gzip body, which
/// <c>OTEL_EXPORTER_OTLP_COMPRESSION</c> can ask for, is kept unzipped.
/// </summary>
internal sealed class FakeOtlpCollector : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly Channel<OtlpRequest> _requests = Channel.CreateUnbounded<OtlpRequest>();
    private readonly ConcurrentQueue<OtlpRequest> _received = new();

    private FakeOtlpCollector(WebApplication app)
    {
        _app = app;
    }

    /// <summary>The OTLP base URL, as <c>OTEL_EXPORTER_OTLP_ENDPOINT</c> would give it.</summary>
    public Uri Endpoint => new(_app.Urls.Single());

    /// <summary>
    /// Every request received so far, in order, whether or not <see cref="NextRequestAsync"/> took it.
    /// </summary>
    public IReadOnlyList<OtlpRequest> Received => [.. _received];

    public static async Task<FakeOtlpCollector> StartAsync(CancellationToken cancellationToken)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();

        // Port 0: the system picks a free port; Kestrel then gives the bound address in Urls.
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var app = builder.Build();
        var collector = new FakeOtlpCollector(app);
        app.Run(collector.ReceiveAsync);
        try
        {
            await app.StartAsync(cancellationToken);
            return collector;
        }
        catch
        {
            await app.DisposeAsync();
            throw;
        }
    }

    /// <summary>The next request received, waiting up to <paramref name="timeout"/>.</summary>
    public async Task<OtlpRequest> NextRequestAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        wait.CancelAfter(timeout);
        return await _requests.Reader.ReadAsync(wait.Token);
    }

    public async ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        await _app.StopAsync(CancellationToken.None);
        await _app.DisposeAsync();
    }

    private async Task ReceiveAsync(HttpContext context)
    {
        using var body = new MemoryStream();
        var encoding = context.Request.Headers.ContentEncoding.ToString();
        if (string.Equals(encoding, "gzip", StringComparison.OrdinalIgnoreCase))
        {
            await using var unzip = new GZipStream(context.Request.Body, CompressionMode.Decompress, leaveOpen: true);
            await unzip.CopyToAsync(body, context.RequestAborted);
        }
        else
        {
            await context.Request.Body.CopyToAsync(body, context.RequestAborted);
        }

        var request = new OtlpRequest(
            context.Request.Method,
            context.Request.Path.Value ?? string.Empty,
            context.Request.ContentType,
            body.ToArray());
        _received.Enqueue(request);
        _requests.Writer.TryWrite(request);
        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = "application/x-protobuf";
    }
}

internal sealed record OtlpRequest(string Method, string Path, string? ContentType, ReadOnlyMemory<byte> Body);
