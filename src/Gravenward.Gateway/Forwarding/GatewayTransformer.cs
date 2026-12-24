using System.Buffers;
using System.Collections.Frozen;
using System.Net.Http.Headers;
using System.Text;
using Gravenward.Core.Decisions;
using Gravenward.Gateway.Pipeline;
using Microsoft.Net.Http.Headers;
using Yarp.ReverseProxy.Forwarder;

namespace Gravenward.Gateway.Forwarding;

/// <summary>
/// The header rules for an allowed request (RTE-3 to RTE-6, RTE-12, RTE-13, RTE-19). The base class copies the caller's
/// headers. This removes the hop-by-hop ones, any named in <c>Connection</c>, <c>Authorization</c> unless the route
/// forwards it and the caller signed in, the URL and method override headers, <c>X-Gravenward-*</c>, every
/// <c>X-Forwarded-*</c> and the other client IP headers, and only then sets the gateway's own. Names are compared
/// case-insensitively with <c>_</c> and <c>.</c> read as <c>-</c>, as IIS, CGI and PHP map those spellings to the same
/// server variable. The caller's other headers, such as <c>X-Request-Id</c> and <c>traceparent</c>, are passed on.
/// </summary>
internal sealed class GatewayTransformer : HttpTransformer
{
    // RTE-3's whole list. YARP 2.3 already skips all but Trailer (and puts back TE: trailers from an HTTP/2 caller), but
    // the requirement should not rest on its internal list.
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
        "Proxy-Authentication-Info",
        "Proxy-Features",
        "Proxy-Instruction",
        "Security-Scheme",
        "ALPN",
        "Close",
        "HTTP2-Settings",
        HeaderNames.UpgradeInsecureRequests,
        HeaderNames.AltSvc,
    ];

    // RTE-3 (Draft 28): some servers serve the path or method these name instead of the one the gateway checked. RTE-6
    // (Draft 28): the gateway is the trust boundary for the client IP, so other proxies' client IP headers never pass.
    // Compared with '_' and '.' read as '-' (RTE-3, Draft 29).
    private static readonly FrozenSet<string> _alwaysRemoved = FrozenSet.Create<string>(
        StringComparer.OrdinalIgnoreCase,
        [
            "X-Original-URL",
            "X-Rewrite-URL",
            "X-HTTP-Method-Override",
            "X-HTTP-Method",
            "X-Method-Override",
            .. ForwardedHeaders.ClientIpHeaders,
        ]);

    // RTE-3: what a query can carry on the request line as it is: printable ASCII but '#', which starts a fragment.
    private static readonly SearchValues<char> _querySendable = SearchValues.Create(
        Enumerable.Range('!', '~' - '!' + 1).Select(code => (char)code).Where(c => c != '#').ToArray());

    // The address is used as given: the query is not decoded, and the path is the one YARP encoded.
    private static readonly UriCreationOptions _asGiven = new() { DangerousDisablePathAndQueryCanonicalization = true };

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

        proxyRequest.RequestUri = DestinationAddress(destinationPrefix, httpContext.Request);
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

        // RTE-3. Every removal comes before the gateway sets its own headers, so Connection: X-Forwarded-For removes only
        // the caller's value.
        foreach (var name in _hopByHop)
        {
            Remove(proxyRequest, name);
        }

        foreach (var name in request.Headers.GetCommaSeparatedValues(HeaderNames.Connection))
        {
            Remove(proxyRequest, name.Trim());
        }

        // RTE-4, IDN-7: a public request's token was never checked.
        if (!forwardToken || caller.IsAnonymous)
        {
            headers.Authorization = null;
        }

        // RTE-3, RTE-5, RTE-6, RTE-19. X-Forwarded-For, -Proto and -Host go too, and are set again below; only their
        // hyphen spellings are read from a trusted peer, so X_Forwarded_For, X.Forwarded.For and the like are removed,
        // not passed on.
        foreach (var name in AlwaysRemovedNames(proxyRequest))
        {
            Remove(proxyRequest, name);
        }

        // RTE-12: with no Host header, HttpClient sends the upstream URI's authority.
        headers.Host = null;

        // RTE-5, RTE-13
        headers.TryAddWithoutValidation(IdentityHeaders.RequestId, gatewayRequest.RequestId);
        if (!caller.IsAnonymous)
        {
            AddIfPresent(headers, IdentityHeaders.Subject, IdentityHeaders.Encode(caller.Subject));
            AddIfPresent(headers, IdentityHeaders.Client, IdentityHeaders.Encode(caller.Client));
        }

        // RTE-6, RTE-19
        var forwarded = gatewayRequest.Forwarded;
        AddIfPresent(headers, ForwardedHeaders.ForHeader, forwarded.For);
        AddIfPresent(headers, ForwardedHeaders.ProtoHeader, forwarded.Proto);
        AddIfPresent(headers, ForwardedHeaders.HostHeader, forwarded.Host);
    }

    /// <summary>
    /// RTE-3: the older system's address for <paramref name="request"/>, with the path that was matched and the query
    /// as the caller sent it. YARP's own address is a <see cref="Uri"/> built with canonicalization, which decodes
    /// escaped unreserved characters (<c>%2E</c>, <c>%41</c>, <c>%7E</c> and the like) in the query, so
    /// <c>?a=%2e%2e</c> would arrive as <c>?a=..</c>. The path is still YARP's encoding of the decoded path; POL-7 has
    /// rejected every dot segment, so canonicalization never changes it.
    /// </summary>
    internal static Uri DestinationAddress(string destinationPrefix, HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        var pathOnly = RequestUtilities.MakeDestinationAddress(destinationPrefix, request.Path, QueryString.Empty);
        var query = ForwardedQuery(request.QueryString.Value);
        return query.Length == 0 ? pathOnly : new Uri(pathOnly.AbsoluteUri + query, in _asGiven);
    }

    /// <summary>
    /// The query as the caller sent it, <c>?</c> included. Only what a request line cannot carry is escaped, as UTF-8:
    /// control characters, space, non-ASCII and <c>#</c>. A <c>%</c> is never decoded or escaped.
    /// </summary>
    internal static string ForwardedQuery(string? query)
    {
        if (string.IsNullOrEmpty(query) || !query.AsSpan().ContainsAnyExcept(_querySendable))
        {
            return query ?? string.Empty;
        }

        var builder = new StringBuilder(query.Length + 16);
        var rest = query.AsSpan();
        while (!rest.IsEmpty)
        {
            var unsendable = rest.IndexOfAnyExcept(_querySendable);
            if (unsendable < 0)
            {
                builder.Append(rest);
                break;
            }

            builder.Append(rest[..unsendable]);
            rest = rest[unsendable..];
            var sendable = rest.IndexOfAny(_querySendable);
            var run = sendable < 0 ? rest : rest[..sendable];
            builder.Append(Uri.EscapeDataString(run));
            rest = rest[run.Length..];
        }

        return builder.ToString();
    }

    private static List<string> AlwaysRemovedNames(HttpRequestMessage proxyRequest)
    {
        var names = new List<string>();
        foreach (var header in proxyRequest.Headers.NonValidated)
        {
            if (IsAlwaysRemoved(header.Key))
            {
                names.Add(header.Key);
            }
        }

        if (proxyRequest.Content is { } content)
        {
            foreach (var header in content.Headers.NonValidated)
            {
                if (IsAlwaysRemoved(header.Key))
                {
                    names.Add(header.Key);
                }
            }
        }

        return names;
    }

    private static bool IsAlwaysRemoved(string name)
    {
        var hyphenated = Hyphenated(name);
        return hyphenated.StartsWith(IdentityHeaders.Prefix, StringComparison.OrdinalIgnoreCase)
            || hyphenated.StartsWith(ForwardedHeaders.Prefix, StringComparison.OrdinalIgnoreCase)
            || _alwaysRemoved.Contains(hyphenated);
    }

    // '_' and '.' read as '-' (RTE-3, RTE-5, RTE-6). Most names hold neither, and are compared without a copy.
    private static string Hyphenated(string name) =>
        name.AsSpan().IndexOfAny('_', '.') < 0
            ? name
            : string.Create(name.Length, name, static (hyphenated, source) =>
            {
                source.AsSpan().CopyTo(hyphenated);
                hyphenated.Replace('_', '-');
                hyphenated.Replace('.', '-');
            });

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
