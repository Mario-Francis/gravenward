using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gravenward.Gateway.IntegrationTests.Support;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace Gravenward.SecurityTests.Support;

/// <summary>One request as the older system received it, by its <c>X-Gravenward-Request-Id</c>.</summary>
internal sealed record UpstreamRequest(string RequestId, string Method, string Path, string RawTarget);

/// <summary>
/// An older system that answers every request, on any path, with LegacyRecords' echo shape (<see cref="Echo"/>), and
/// keeps each request it was sent, so a test can show that a denied request never reached it.
/// </summary>
internal sealed class EchoUpstream : IAsyncDisposable
{
    private readonly TestUpstream _upstream;
    private readonly ConcurrentQueue<UpstreamRequest> _received;

    private EchoUpstream(TestUpstream upstream, ConcurrentQueue<UpstreamRequest> received)
    {
        _upstream = upstream;
        _received = received;
    }

    public Uri Address => _upstream.Address;

    public int Requests => _upstream.Requests;

    public UpstreamRequest[] Received => [.. _received];

    public static async Task<EchoUpstream> StartAsync(CancellationToken cancellationToken)
    {
        var received = new ConcurrentQueue<UpstreamRequest>();
        var upstream = await TestUpstream.StartAsync(context => EchoAsync(context, received), cancellationToken);
        return new EchoUpstream(upstream, received);
    }

    public bool Saw(string requestId) =>
        _received.Any(request => string.Equals(request.RequestId, requestId, StringComparison.Ordinal));

    public async ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        await _upstream.DisposeAsync();
    }

    private static async Task EchoAsync(HttpContext context, ConcurrentQueue<UpstreamRequest> received)
    {
        var request = context.Request;
        var cancellationToken = context.RequestAborted;
        using var bodyCopy = new MemoryStream();
        await request.Body.CopyToAsync(bodyCopy, cancellationToken);
        var body = bodyCopy.ToArray();
        var rawTarget = context.Features.Get<IHttpRequestFeature>()?.RawTarget ?? string.Empty;
        var path = request.Path.Value ?? string.Empty;
        var requestId = request.Headers["X-Gravenward-Request-Id"].ToString();
        received.Enqueue(new UpstreamRequest(requestId, request.Method, path, rawTarget));

        using var json = new MemoryStream();
        await using (var writer = new Utf8JsonWriter(json))
        {
            writer.WriteStartObject();
            writer.WriteString("method", request.Method);
            writer.WriteString("path", path);
            writer.WriteString("raw_target", rawTarget);
            writer.WriteString("query_string", request.QueryString.Value ?? string.Empty);
            writer.WriteStartObject("headers");
            foreach (var header in request.Headers)
            {
                writer.WriteStartArray(header.Key);
                foreach (var value in header.Value)
                {
                    writer.WriteStringValue(value ?? string.Empty);
                }

                writer.WriteEndArray();
            }

            writer.WriteEndObject();
            writer.WriteString("body", Encoding.UTF8.GetString(body));
            writer.WriteNumber("body_length", body.Length);
            writer.WriteString("body_sha256", Convert.ToHexStringLower(SHA256.HashData(body)));
            writer.WriteEndObject();
        }

        context.Response.ContentType = "application/json";
        context.Response.ContentLength = json.Length;
        await context.Response.Body.WriteAsync(json.ToArray(), cancellationToken);
    }
}
