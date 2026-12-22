using System.Collections.Frozen;
using System.Net.Http.Headers;
using Gravenward.Core.Decisions;
using Gravenward.Gateway.Pipeline;
using Microsoft.Net.Http.Headers;
using Yarp.ReverseProxy.Forwarder;

namespace Gravenward.Gateway.Forwarding;

/// <summary>
/// The header rules for an allowed request (RTE-3 to RTE-6, RTE-12, RTE-13, RTE-19). Everything else, including the
/// caller's <c>X-Request-Id</c> and <c>traceparent</c>, is copied by the base class unchanged.
/// </summary>
internal sealed class GatewayTransformer : HttpTransformer
{
    // RTE-3, plus Proxy-Connection, which some clients still send.
    private static readonly string[] _hopByHop =
    [
        HeaderNames.Connection,
        HeaderNames.KeepAlive,
        HeaderNames.TransferEncoding,
        HeaderNames.Upgrade,
        HeaderNames.TE,
        HeaderNames.Trailer,
        HeaderNames.ProxyAuthorization,
        HeaderNames.ProxyAuthenticate,
        HeaderNames.ProxyConnection,
    ];

    // Headers that HttpClient keeps on the content rather than on the request.
    private static readonly FrozenSet<string> _contentHeaders = FrozenSet.Create<string>(
        StringComparer.OrdinalIgnoreCase,
        [
            HeaderNames.Allow,
            HeaderNames.ContentDisposition,
            HeaderNames.ContentEncoding,
            HeaderNames.ContentLanguage,
            HeaderNames.ContentLength,
            HeaderNames.ContentLocation,
            HeaderNames.ContentMD5,
            HeaderNames.ContentRange,
            HeaderNames.ContentType,
            HeaderNames.Expires,
            HeaderNames.LastModified,
        ]);

    public override async ValueTask TransformRequestAsync(
        HttpContext httpContext,
        HttpRequestMessage proxyRequest,
        string destinationPrefix,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(proxyRequest);

        await base.TransformRequestAsync(httpContext, proxyRequest, destinationPrefix, cancellationToken);

        var gatewayRequest = httpContext.Features.Get<GatewayRequest>()
            ?? throw new InvalidOperationException("The request has no gateway state.");
        var decision = gatewayRequest.Decision;
        if (decision is not { IsAllowed: true, Route: { } route, Caller: { } caller })
        {
            throw new InvalidOperationException("Only allowed requests are forwarded.");
        }

        Apply(httpContext.Request, proxyRequest, gatewayRequest, route.ForwardToken, caller);
        proxyRequest.Options.Set(GatewayRequest.OptionsKey, gatewayRequest);
    }

    public override ValueTask<bool> TransformResponseAsync(
        HttpContext httpContext,
        HttpResponseMessage? proxyResponse,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        if (proxyResponse is not null)
        {
            httpContext.Features.Get<GatewayRequest>()?.RecordUpstreamStatus((int)proxyResponse.StatusCode);
        }

        return base.TransformResponseAsync(httpContext, proxyResponse, cancellationToken);
    }

    internal static void Apply(
        HttpRequest request,
        HttpRequestMessage proxyRequest,
        GatewayRequest gatewayRequest,
        bool forwardToken,
        Caller caller)
    {
        var headers = proxyRequest.Headers;

        // RTE-12: with no Host header, HttpClient sends the upstream URI's authority.
        headers.Host = null;

        // RTE-3: headers the caller names in Connection are hop-by-hop too.
        foreach (var name in request.Headers.GetCommaSeparatedValues(HeaderNames.Connection))
        {
            Remove(proxyRequest, name.Trim());
        }

        foreach (var name in _hopByHop)
        {
            Remove(proxyRequest, name);
        }

        // RTE-4
        if (!forwardToken)
        {
            headers.Authorization = null;
        }

        // RTE-5, RTE-13
        foreach (var name in GravenwardHeaderNames(proxyRequest))
        {
            Remove(proxyRequest, name);
        }

        headers.TryAddWithoutValidation(IdentityHeaders.RequestId, gatewayRequest.RequestId);
        if (!caller.IsAnonymous)
        {
            AddIfPresent(headers, IdentityHeaders.Subject, IdentityHeaders.Encode(caller.Subject));
            AddIfPresent(headers, IdentityHeaders.Client, IdentityHeaders.Encode(caller.Client));
        }

        // RTE-6, RTE-19
        Remove(proxyRequest, ForwardedHeaders.ForwardedHeader);
        Remove(proxyRequest, ForwardedHeaders.ForHeader);
        Remove(proxyRequest, ForwardedHeaders.ProtoHeader);
        Remove(proxyRequest, ForwardedHeaders.HostHeader);
        var forwarded = gatewayRequest.Forwarded;
        AddIfPresent(headers, ForwardedHeaders.ForHeader, forwarded.For);
        AddIfPresent(headers, ForwardedHeaders.ProtoHeader, forwarded.Proto);
        AddIfPresent(headers, ForwardedHeaders.HostHeader, forwarded.Host);
    }

    private static List<string> GravenwardHeaderNames(HttpRequestMessage proxyRequest)
    {
        var names = new List<string>();
        foreach (var header in proxyRequest.Headers.NonValidated)
        {
            if (header.Key.StartsWith(IdentityHeaders.Prefix, StringComparison.OrdinalIgnoreCase))
            {
                names.Add(header.Key);
            }
        }

        if (proxyRequest.Content is { } content)
        {
            foreach (var header in content.Headers.NonValidated)
            {
                if (header.Key.StartsWith(IdentityHeaders.Prefix, StringComparison.OrdinalIgnoreCase))
                {
                    names.Add(header.Key);
                }
            }
        }

        return names;
    }

    private static void AddIfPresent(HttpRequestHeaders headers, string name, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            headers.TryAddWithoutValidation(name, value);
        }
    }

    private static void Remove(HttpRequestMessage proxyRequest, string name)
    {
        if (name.Length == 0)
        {
            return;
        }

        if (_contentHeaders.Contains(name))
        {
            proxyRequest.Content?.Headers.Remove(name);
            return;
        }

        try
        {
            proxyRequest.Headers.Remove(name);
            proxyRequest.Content?.Headers.Remove(name);
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException)
        {
            // A name that is not a valid request header name (such as a response-only header) cannot have been added.
        }
    }
}
