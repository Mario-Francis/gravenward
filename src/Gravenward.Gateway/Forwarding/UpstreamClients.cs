using System.Net;
using System.Security.Cryptography.X509Certificates;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Telemetry;
using Yarp.ReverseProxy.Forwarder;

namespace Gravenward.Gateway.Forwarding;

/// <summary>One HTTP client per route, built once at startup from the policy (RTE-7, RTE-8).</summary>
internal sealed class UpstreamClients : IDisposable
{
    private readonly Dictionary<string, Upstream> _byRouteId = new(StringComparer.Ordinal);

    /// <param name="metrics">The upstream duration metric (TEL-2); null records none.</param>
    public UpstreamClients(GatewayPolicy policy, GatewayMetrics? metrics = null)
    {
        ArgumentNullException.ThrowIfNull(policy);

        try
        {
            foreach (var route in policy.Routes)
            {
                _byRouteId.Add(route.Id, Upstream.Create(route, metrics));
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public Upstream For(RoutePolicy route)
    {
        ArgumentNullException.ThrowIfNull(route);
        return _byRouteId[route.Id];
    }

    public void Dispose()
    {
        foreach (var upstream in _byRouteId.Values)
        {
            upstream.Dispose();
        }

        _byRouteId.Clear();
        GC.SuppressFinalize(this);
    }

    internal sealed class Upstream : IDisposable
    {
        private readonly X509Certificate2Collection? _authorities;

        private Upstream(RoutePolicy route, HttpMessageInvoker invoker, X509Certificate2Collection? authorities)
        {
            // The forwarder appends the request path to this, so the upstream's own path becomes a prefix.
            DestinationPrefix = route.Upstream.AbsoluteUri;
            Invoker = invoker;
            RequestConfig = new ForwarderRequestConfig { ActivityTimeout = TimeSpan.FromSeconds(route.TimeoutSeconds) };
            _authorities = authorities;
        }

        public string DestinationPrefix { get; }

        public HttpMessageInvoker Invoker { get; }

        public ForwarderRequestConfig RequestConfig { get; }

        public static Upstream Create(RoutePolicy route, GatewayMetrics? metrics)
        {
            var authorities = route.UpstreamCaFile is { } caFile ? UpstreamCertificates.Load(caFile) : null;
            // ConnectTimeout stays infinite: connecting is part of the deadline in UpstreamTimeoutHandler, which is marked
            // as a timeout and so always gives 504 (RTE-8), whatever the forwarder makes of the error.
            var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.None,
                UseCookies = false,
                EnableMultipleHttp2Connections = true,

                // TEL-1: the outgoing traceparent is the gateway's own (UpstreamTimeoutHandler), or the caller's.
                ActivityHeadersPropagator = null,
            };

            // Without a CA file the platform's own checks against the system store apply. Nothing turns checks off.
            if (authorities is not null)
            {
                handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                    UpstreamCertificates.IsTrusted(authorities, certificate, chain, errors);
            }

            var invoker = new HttpMessageInvoker(
                new UpstreamTimeoutHandler(handler, route, metrics), disposeHandler: true);
            return new Upstream(route, invoker, authorities);
        }

        public void Dispose()
        {
            Invoker.Dispose();
            if (_authorities is not null)
            {
                foreach (var authority in _authorities)
                {
                    authority.Dispose();
                }
            }

            GC.SuppressFinalize(this);
        }
    }
}
