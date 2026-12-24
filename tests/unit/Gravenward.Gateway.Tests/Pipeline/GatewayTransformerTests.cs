using System.Net;
using Gravenward.Core.Decisions;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Forwarding;
using Gravenward.Gateway.Pipeline;
using Microsoft.AspNetCore.Http;

namespace Gravenward.Gateway.Tests.Pipeline;

// T08: the header rules on an outgoing request, RTE-3 to RTE-6, RTE-12, RTE-13 and RTE-19.
public sealed class GatewayTransformerTests
{
    private const string _requestId = "01JFZ8Q6Y3S5V7X9A1C3E5G7J9";

    private static readonly GatewayPolicy _policy = PolicyLoader.Parse(
        """
        version: 1
        routes:
          - id: plain
            match: { path_prefix: /plain }
            upstream: http://upstream.internal:8080
            protocol: http
            rules:
              - id: read
                effect: allow
                path: /plain/**
                require: { roles: [reader] }
              - id: open
                effect: allow
                path: /plain/public
                public: true
          - id: token
            match: { path_prefix: /token }
            upstream: http://upstream.internal:8080
            protocol: http
            forward_token: true
            rules:
              - id: token-read
                effect: allow
                path: /token/**
                require: { roles: [reader] }
              - id: token-open
                effect: allow
                path: /token/public
                public: true
        """,
        "test-policy.yaml");

    [Fact]
    public async Task HopByHopHeadersAndHeadersNamedInConnectionAreRemoved()
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));
        var headers = context.Request.Headers;
        headers.Connection = "keep-alive, X-Hop";
        headers.KeepAlive = "timeout=5";
        headers["X-Hop"] = "secret";
        headers.TE = "trailers";
        headers.Trailer = "X-Checksum";
        headers.ProxyAuthorization = "Basic dXNlcjpwYXNz";
        headers["Proxy-Connection"] = "keep-alive";
        headers["X-Custom"] = "kept";

        var proxyRequest = await TransformAsync(context);

        foreach (var name in new[] { "Connection", "Keep-Alive", "X-Hop", "TE", "Trailer", "Proxy-Authorization", "Proxy-Connection" })
        {
            Assert.False(Has(proxyRequest, name), name);
        }

        Assert.Equal("kept", Value(proxyRequest, "X-Custom"));
    }

    // RTE-3 (Draft 10): the whole list, whether or not YARP's own list covers a name. HttpClient takes no
    // Proxy-Authenticate or Alt-Svc on a request at all, so those two rows only show that removing them does not fail.
    [Theory]
    [InlineData("Connection")]
    [InlineData("Keep-Alive")]
    [InlineData("Transfer-Encoding")]
    [InlineData("Upgrade")]
    [InlineData("TE")]
    [InlineData("Trailer")]
    [InlineData("Proxy-Authorization")]
    [InlineData("Proxy-Authenticate")]
    [InlineData("Proxy-Connection")]
    [InlineData("Proxy-Authentication-Info")]
    [InlineData("Proxy-Features")]
    [InlineData("Proxy-Instruction")]
    [InlineData("Security-Scheme")]
    [InlineData("ALPN")]
    [InlineData("Close")]
    [InlineData("HTTP2-Settings")]
    [InlineData("Upgrade-Insecure-Requests")]
    [InlineData("Alt-Svc")]
    public async Task ListedHeaderAddedAfterTheBaseCopyIsRemoved(string name)
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));
        var proxyRequest = new HttpRequestMessage(HttpMethod.Get, new Uri("http://upstream.internal:8080/plain/x"));
        proxyRequest.Headers.TryAddWithoutValidation(name, "1");

        GatewayTransformer.Apply(
            context.Request, proxyRequest, context.Features.Get<GatewayRequest>()!, forwardToken: false, Signed("user-1", "client-1"));

        Assert.False(Has(proxyRequest, name), name);
    }

    [Fact]
    public async Task ConnectionCannotRemoveTheGatewaysOwnHeaders()
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));
        context.Request.Headers.Connection =
            "X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host, X-Gravenward-Request-Id, X-Gravenward-Subject, Host";
        context.Request.Headers["X-Forwarded-For"] = "1.2.3.4";

        var proxyRequest = await TransformAsync(context);

        Assert.Equal("10.0.0.5", Value(proxyRequest, "X-Forwarded-For"));
        Assert.Equal("http", Value(proxyRequest, "X-Forwarded-Proto"));
        Assert.Equal("portal.example.test", Value(proxyRequest, "X-Forwarded-Host"));
        Assert.Equal(_requestId, Value(proxyRequest, "X-Gravenward-Request-Id"));
        Assert.Equal("user-1", Value(proxyRequest, "X-Gravenward-Subject"));
    }

    [Fact]
    public async Task HostIsTheUpstreamsAndTheCallersGoesToForwardedHost()
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));

        var proxyRequest = await TransformAsync(context);

        Assert.Null(proxyRequest.Headers.Host);
        Assert.Equal("portal.example.test", Value(proxyRequest, "X-Forwarded-Host"));
    }

    [Fact]
    public async Task AuthorizationIsRemovedByDefault()
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));
        context.Request.Headers.Authorization = "Bearer abc.def.ghi";

        var proxyRequest = await TransformAsync(context);

        Assert.Null(proxyRequest.Headers.Authorization);
        Assert.False(Has(proxyRequest, "Authorization"));
    }

    [Fact]
    public async Task AuthorizationIsKeptWithForwardToken()
    {
        var context = await AllowedContextAsync("/token/x", Signed("user-1", "client-1"));
        context.Request.Headers.Authorization = "Bearer abc.def.ghi";

        var proxyRequest = await TransformAsync(context);

        Assert.Equal("Bearer abc.def.ghi", Value(proxyRequest, "Authorization"));
    }

    // RTE-4, IDN-7
    [Fact]
    public async Task PublicRequestNeverForwardsAuthorizationEvenWithForwardToken()
    {
        var context = await AllowedContextAsync("/token/public", Signed("user-1", "client-1"));
        context.Request.Headers.Authorization = "Bearer abc.def.ghi";

        var proxyRequest = await TransformAsync(context);

        Assert.True(context.Features.Get<GatewayRequest>()!.Decision!.Caller!.IsAnonymous);
        Assert.False(Has(proxyRequest, "Authorization"));
    }

    [Fact]
    public async Task CallerGravenwardHeadersAreReplacedByTheGatewaysOwn()
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user 1", "client-1"));
        context.Request.Headers["X-Gravenward-Subject"] = "admin";
        context.Request.Headers["x-gravenward-client"] = "trusted-app";
        context.Request.Headers["X-GRAVENWARD-Role"] = "superuser";
        context.Request.Headers["X-Gravenward-Request-Id"] = "forged";

        var proxyRequest = await TransformAsync(context);

        Assert.Equal("user%201", Value(proxyRequest, "X-Gravenward-Subject"));
        Assert.Equal("client-1", Value(proxyRequest, "X-Gravenward-Client"));
        Assert.Equal(_requestId, Value(proxyRequest, "X-Gravenward-Request-Id"));
        Assert.False(Has(proxyRequest, "X-Gravenward-Role"));
    }

    [Fact]
    public async Task MissingOrEmptyIdentityValuesSendNoHeader()
    {
        var context = await AllowedContextAsync("/plain/x", Signed(subject: null, client: ""));
        context.Request.Headers["X-Gravenward-Subject"] = "admin";

        var proxyRequest = await TransformAsync(context);

        Assert.False(Has(proxyRequest, "X-Gravenward-Subject"));
        Assert.False(Has(proxyRequest, "X-Gravenward-Client"));
        Assert.Equal(_requestId, Value(proxyRequest, "X-Gravenward-Request-Id"));
    }

    [Fact]
    public async Task PublicRequestGetsOnlyTheRequestId()
    {
        var context = await AllowedContextAsync("/plain/public", Signed("user-1", "client-1"));
        context.Request.Headers["X-Gravenward-Subject"] = "admin";
        context.Request.Headers["X-Gravenward-Client"] = "trusted-app";

        var proxyRequest = await TransformAsync(context);

        Assert.True(context.Features.Get<GatewayRequest>()!.Decision!.Caller!.IsAnonymous);
        Assert.False(Has(proxyRequest, "X-Gravenward-Subject"));
        Assert.False(Has(proxyRequest, "X-Gravenward-Client"));
        Assert.Equal(_requestId, Value(proxyRequest, "X-Gravenward-Request-Id"));
    }

    [Fact]
    public async Task ForwardedHeadersAreTheComputedOnesAndForwardedIsRemoved()
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));
        context.Request.Headers["Forwarded"] = "for=1.2.3.4;proto=https";
        context.Request.Headers["X-Forwarded-For"] = "1.2.3.4";
        context.Request.Headers["X-Forwarded-Proto"] = "https";

        var proxyRequest = await TransformAsync(context);

        Assert.False(Has(proxyRequest, "Forwarded"));
        Assert.Equal("10.0.0.5", Value(proxyRequest, "X-Forwarded-For"));
        Assert.Equal("http", Value(proxyRequest, "X-Forwarded-Proto"));
        Assert.Equal("portal.example.test", Value(proxyRequest, "X-Forwarded-Host"));
    }

    // RTE-3 (Draft 28): a server may serve the path or method these name instead of the one the gateway checked. The
    // '_' and '.' spellings go too (Draft 29), as IIS, CGI and PHP map them to the same server variable.
    [Theory]
    [InlineData("X-Original-URL")]
    [InlineData("x-original-url")]
    [InlineData("X_Original_URL")]
    [InlineData("X-Rewrite-URL")]
    [InlineData("X_Rewrite_Url")]
    [InlineData("X-HTTP-Method-Override")]
    [InlineData("X_HTTP_Method_Override")]
    [InlineData("X-HTTP_Method-Override")]
    [InlineData("X-HTTP-Method")]
    [InlineData("x_http_method")]
    [InlineData("X-Method-Override")]
    [InlineData("X_METHOD_OVERRIDE")]
    [InlineData("X.Original.URL")]
    [InlineData("x.rewrite.url")]
    [InlineData("X.HTTP.Method.Override")]
    [InlineData("X-HTTP.Method_Override")]
    [InlineData("X.HTTP.Method")]
    [InlineData("X.Method-Override")]
    public async Task UrlAndMethodOverrideHeadersAreRemoved(string name)
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));
        context.Request.Headers[name] = "/admin";
        context.Request.Headers["X-Custom"] = "kept";

        var proxyRequest = await TransformAsync(context);

        Assert.False(Has(proxyRequest, name), name);
        Assert.Equal("kept", Value(proxyRequest, "X-Custom"));
    }

    // RTE-6 (Draft 28): the gateway is the trust boundary for the client IP. X_Forwarded_For and X.Forwarded.For
    // (Draft 29) are not X-Forwarded-For, so they are removed rather than read.
    [Theory]
    [InlineData("Forwarded")]
    [InlineData("X-Real-IP")]
    [InlineData("x-real-ip")]
    [InlineData("X_Real_IP")]
    [InlineData("True-Client-IP")]
    [InlineData("True_Client_IP")]
    [InlineData("X-Client-IP")]
    [InlineData("CF-Connecting-IP")]
    [InlineData("cf_connecting_ip")]
    [InlineData("X-Forwarded-Port")]
    [InlineData("X-Forwarded-Server")]
    [InlineData("x-forwarded-prefix")]
    [InlineData("X_Forwarded_For")]
    [InlineData("X_Forwarded_Proto")]
    [InlineData("x_forwarded-host")]
    [InlineData("X.Real.IP")]
    [InlineData("True.Client.IP")]
    [InlineData("X.Client_IP")]
    [InlineData("cf.connecting.ip")]
    [InlineData("X.Forwarded.Port")]
    [InlineData("X.Forwarded.For")]
    [InlineData("X.Forwarded.Proto")]
    [InlineData("x.forwarded_host")]
    public async Task OtherClientIpHeadersAreRemoved(string name)
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));
        context.Request.Headers[name] = "203.0.113.7";

        var proxyRequest = await TransformAsync(context);

        Assert.False(Has(proxyRequest, name), name);
        Assert.Equal("10.0.0.5", Value(proxyRequest, "X-Forwarded-For"));
        Assert.Equal("http", Value(proxyRequest, "X-Forwarded-Proto"));
        Assert.Equal("portal.example.test", Value(proxyRequest, "X-Forwarded-Host"));
    }

    // RTE-6, RTE-19: a trusted peer's X-Forwarded-For is appended to; its X_Forwarded_For or X.Forwarded.For is not
    // read or passed on.
    [Theory]
    [InlineData("X_Forwarded_For")]
    [InlineData("X.Forwarded.For")]
    [InlineData("x.forwarded_for")]
    public async Task UnderscoreOrDotForwardedForFromATrustedPeerIsRemovedNotAppended(string name)
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));
        context.Request.Headers["X-Forwarded-For"] = "203.0.113.7";
        context.Request.Headers[name] = "198.51.100.9";
        var decision = context.Features.Get<GatewayRequest>()!.Decision;
        var forwarded = ForwardedHeaders.Compute(
            context.Connection.RemoteIpAddress,
            peerIsTrusted: true,
            context.Request.Headers["X-Forwarded-For"],
            default,
            default,
            "http",
            "portal.example.test");
        context.Features.Set(new GatewayRequest(_requestId, forwarded) { Decision = decision });

        var proxyRequest = await TransformAsync(context);

        Assert.Equal("203.0.113.7, 10.0.0.5", Value(proxyRequest, "X-Forwarded-For"));
        Assert.False(Has(proxyRequest, name), name);
        Assert.Equal(IPAddress.Parse("203.0.113.7"), forwarded.SourceIp);
    }

    // RTE-5 (Draft 28, Draft 29): IIS, CGI and PHP read X_Gravenward_Subject and X.Gravenward.Subject as
    // X-Gravenward-Subject.
    [Theory]
    [InlineData("/plain/x", "user-1")]
    [InlineData("/plain/public", null)]
    public async Task UnderscoreAndDotSpellingsOfGravenwardHeadersAreRemoved(string path, string? subject)
    {
        var context = await AllowedContextAsync(path, Signed("user-1", "client-1"));
        string[] forged =
        [
            "X_Gravenward_Subject", "x_gravenward_client", "X-Gravenward_Role", "X_GRAVENWARD-Request-Id",
            "X.Gravenward.Subject", "x.gravenward.client", "X-Gravenward.Role", "X.GRAVENWARD_Request.Id",
        ];
        foreach (var name in forged)
        {
            context.Request.Headers[name] = "admin";
        }

        var proxyRequest = await TransformAsync(context);

        foreach (var name in forged)
        {
            Assert.False(Has(proxyRequest, name), name);
        }

        Assert.Equal(subject, Value(proxyRequest, "X-Gravenward-Subject"));
        Assert.Equal(_requestId, Value(proxyRequest, "X-Gravenward-Request-Id"));
    }

    // Only the listed names and the two prefixes go.
    [Theory]
    [InlineData("X-Gravenward")]
    [InlineData("X-Gravenwardx")]
    [InlineData("X-Forwarded")]
    [InlineData("X-ForwardedFor")]
    [InlineData("X-HTTP-Method-Overrides")]
    [InlineData("X-Real-IP-Hint")]
    [InlineData("X_Custom")]
    [InlineData("X.Custom")]
    [InlineData("X.Gravenward")]
    [InlineData("X.Forwarded")]
    [InlineData("X.Real.IP.Hint")]
    public async Task SimilarNamesArePassedOn(string name)
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));
        context.Request.Headers[name] = "kept";

        var proxyRequest = await TransformAsync(context);

        Assert.Equal("kept", Value(proxyRequest, name));
    }

    [Fact]
    public async Task OtherHeadersPassUnchanged()
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));
        context.Request.Headers["X-Request-Id"] = "caller-chosen";
        context.Request.Headers["traceparent"] = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        context.Request.Headers.Accept = "application/json";

        var proxyRequest = await TransformAsync(context);

        Assert.Equal("caller-chosen", Value(proxyRequest, "X-Request-Id"));
        Assert.Equal("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", Value(proxyRequest, "traceparent"));
        Assert.Equal("application/json", Value(proxyRequest, "Accept"));
    }

    // RTE-3: System.Uri's canonicalization would decode the escaped unreserved characters.
    [Theory]
    [InlineData("/plain/x", "?a=%2e%2e&b=%7E%41%2d%5F%30", "/plain/x?a=%2e%2e&b=%7E%41%2d%5F%30")]
    [InlineData("/plain/x", "?path=/../admin&q=%2F%3F%26&r=%zz", "/plain/x?path=/../admin&q=%2F%3F%26&r=%zz")]
    [InlineData("/plain/a b/\u00FC", "?x=1", "/plain/a%20b/%C3%BC?x=1")]
    [InlineData("/plain/x", "", "/plain/x")]
    public async Task TheQueryIsForwardedAsSent(string path, string query, string pathAndQuery)
    {
        var context = await AllowedContextAsync(path, Signed("user-1", "client-1"));
        context.Request.QueryString = new QueryString(query);

        var address = (await TransformAsync(context)).RequestUri!;

        Assert.Equal(pathAndQuery, address.PathAndQuery);
        Assert.Equal("http://upstream.internal:8080" + pathAndQuery, address.AbsoluteUri);
    }

    // Only what a request line cannot carry is escaped.
    [Theory]
    [InlineData(null, "")]
    [InlineData("", "")]
    [InlineData("?", "?")]
    [InlineData("?a=b c", "?a=b%20c")]
    [InlineData("?a=\t\u0001\u007F", "?a=%09%01%7F")]
    [InlineData("?a=\u00FC\u65E5", "?a=%C3%BC%E6%97%A5")]
    [InlineData("?a#b", "?a%23b")]
    [InlineData("?a=\"<>\\^`{|}[]", "?a=\"<>\\^`{|}[]")]
    public void OnlyWhatARequestLineCannotCarryIsEscaped(string? query, string forwarded)
    {
        Assert.Equal(forwarded, GatewayTransformer.ForwardedQuery(query));
    }

    [Fact]
    public async Task TheRequestStateTravelsWithTheOutgoingRequest()
    {
        var context = await AllowedContextAsync("/plain/x", Signed("user-1", "client-1"));

        var proxyRequest = await TransformAsync(context);

        Assert.True(proxyRequest.Options.TryGetValue(GatewayRequest.OptionsKey, out var state));
        Assert.Same(context.Features.Get<GatewayRequest>(), state);
    }

    private static Caller Signed(string? subject, string? client) => new("idp", subject, client, ["reader"], []);

    private static async Task<DefaultHttpContext> AllowedContextAsync(string path, Caller caller)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Scheme = "http";
        context.Request.Path = path;
        context.Request.Headers.Host = "portal.example.test";
        context.Connection.RemoteIpAddress = IPAddress.Parse("10.0.0.5");

        var decision = await new DecisionEngine(_policy).DecideAsync(
            new DecisionRequest { Host = "portal.example.test", Method = "GET", Path = path },
            new FixedAuthenticator(caller),
            TestContext.Current.CancellationToken);
        Assert.True(decision.IsAllowed);

        var forwarded = ForwardedHeaders.Compute(context.Connection.RemoteIpAddress, false, default, default, default, "http", "portal.example.test");
        context.Features.Set(new GatewayRequest(_requestId, forwarded) { Decision = decision });
        return context;
    }

    private static async Task<HttpRequestMessage> TransformAsync(DefaultHttpContext context)
    {
        var proxyRequest = new HttpRequestMessage(HttpMethod.Get, new Uri("http://upstream.internal:8080" + context.Request.Path));
        await new GatewayTransformer().TransformRequestAsync(
            context, proxyRequest, "http://upstream.internal:8080/", TestContext.Current.CancellationToken);
        return proxyRequest;
    }

    private static bool Has(HttpRequestMessage request, string name) =>
        request.Headers.NonValidated.Contains(name) || (request.Content?.Headers.NonValidated.Contains(name) ?? false);

    private static string? Value(HttpRequestMessage request, string name) =>
        request.Headers.NonValidated.TryGetValues(name, out var values) ? values.ToString() : null;

    private sealed class FixedAuthenticator(Caller caller) : ICallerAuthenticator
    {
        public Task<AuthenticationResult> AuthenticateAsync(CancellationToken cancellationToken) =>
            Task.FromResult(AuthenticationResult.Success(caller));
    }
}
