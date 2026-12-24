using System.Net;
using System.Text.Json.Nodes;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Testing;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.SecurityTests.Support;

/// <summary>
/// One gateway per test class on real Kestrel, in front of <see cref="EchoUpstream"/> and LegacyPermits, with the test
/// identity provider and <see cref="Policy"/>. Tests in a class run one at a time, so the upstream's request count
/// before and after a request shows whether that request reached it.
/// </summary>
public abstract class SecurityGatewayBase : IAsyncLifetime
{
    private EchoUpstream? _upstream;
    private LegacyPermitsServer? _permits;
    private GatewayServer? _gateway;

    internal TestIdentity Identity { get; } = new();

    internal EchoUpstream Upstream => _upstream ?? throw new InvalidOperationException("Not started.");

    internal LegacyPermitsServer Permits => _permits ?? throw new InvalidOperationException("Not started.");

    internal GatewayServer Gateway => _gateway ?? throw new InvalidOperationException("Not started.");

    private protected abstract IPNetwork[] TrustedProxies { get; }

    /// <summary>
    /// Each deny rule names the plain path that an alias would reach, and <c>records-read</c> allows everything else,
    /// so an alias that got past the path check would be allowed: the deny of a bypass test can only be the check's.
    /// </summary>
    internal static string Policy(Uri upstream, Uri permits) =>
        $$"""
        version: 1
        {{TestIdentity.IssuersYaml}}
        routes:
          - id: records
            match:
              path_prefix: /api/records
            upstream: {{upstream}}
            protocol: http
            rules:
              - id: health
                effect: allow
                methods: [GET]
                path: /api/records/health
                public: true
              - id: admin-locked
                effect: deny
                path: /api/records/admin/**
              - id: a-admin-locked
                effect: deny
                path: /api/records/a/admin/**
              - id: administration-locked
                effect: deny
                path: /api/records/administration/**
              - id: records-read
                effect: allow
                path: /api/records/**
                require: { scopes: [records.read] }
          - id: token
            match:
              path_prefix: /api/token
            upstream: {{upstream}}
            protocol: http
            forward_token: true
            rules:
              - id: token-public
                effect: allow
                path: /api/token/public
                public: true
              - id: token-read
                effect: allow
                path: /api/token/**
                require: { scopes: [records.read] }
          - id: short-names
            match:
              path_prefix: /api/short
            upstream: {{upstream}}
            protocol: http
            allow_tilde_digit: true
            rules:
              - id: short-administration-locked
                effect: deny
                path: /api/short/administration/**
              - id: short-read
                effect: allow
                path: /api/short/**
                require: { scopes: [records.read] }
          - id: soap
            match:
              path_prefix: /api/soap
            upstream: {{upstream}}
            protocol: soap
            max_body_mb: 1
            rules:
              - id: no-delete
                effect: deny
                soap_operation: [DeletePermit]
              - id: soap-any
                effect: allow
                methods: [POST]
                require: { scopes: [permits.read] }
          - id: permits
            match:
              path_prefix: /PermitService.asmx
            upstream: {{permits}}
            protocol: soap
            rules:
              - id: permits-read
                effect: allow
                soap_operation: [GetPermit]
                require: { scopes: [permits.read] }
        """;

    public async ValueTask InitializeAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _upstream = await EchoUpstream.StartAsync(cancellationToken);
        _permits = await LegacyPermitsServer.StartAsync(certificates: null, cancellationToken);
        _gateway = await GatewayServer.StartAsync(
            Policy(_upstream.Address, _permits.HttpAddress), Identity, cancellationToken, TrustedProxies);
    }

    public async ValueTask DisposeAsync()
    {
        if (_gateway is not null)
        {
            await _gateway.DisposeAsync();
        }

        if (_permits is not null)
        {
            await _permits.DisposeAsync();
        }

        if (_upstream is not null)
        {
            await _upstream.DisposeAsync();
        }

        Identity.Dispose();
        GC.SuppressFinalize(this);
    }

    internal string Token(Action<JsonObject>? change = null) => Identity.Token(change);

    internal Task<RawResponse> SendAsync(byte[] request) =>
        RawHttp.SendAsync(Gateway.MainPort, request, TestContext.Current.CancellationToken);

    /// <summary>
    /// Sends <paramref name="request"/> and checks the whole refusal: the RTE-11 error with <paramref name="status"/>
    /// and <paramref name="reason"/>, a deny entry with that reason and no completion, no upstream status, and no
    /// request at <see cref="Upstream"/>, where every route of the attacks goes. Returns the request ID.
    /// </summary>
    internal async Task<string> DeniedAsync(byte[] request, int status, string reason)
    {
        var before = Upstream.Requests;
        var response = await SendAsync(request);
        GatewayErrors.AssertRaw(response, status, reason);
        var requestId = response.Header("X-Request-Id")!;
        await AssertNotForwardedAsync(requestId, reason, before);
        return requestId;
    }

    /// <summary>As <see cref="DeniedAsync(byte[], int, string)"/>, for a request HttpClient sends.</summary>
    internal async Task<string> DeniedAsync(HttpRequestMessage request, HttpStatusCode status, string reason)
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var before = Upstream.Requests;
        using var client = Gateway.CreateClient();
        using var response = await client.SendAsync(request, cancellationToken);
        var requestId = await GatewayErrors.AssertAsync(response, status, reason, cancellationToken);
        await AssertNotForwardedAsync(requestId, reason, before);
        return requestId;
    }

    /// <summary>
    /// Sends <paramref name="request"/>, which must be allowed and forwarded to <see cref="Upstream"/> with the
    /// positive control header (<see cref="RawRequest.ControlHeader"/>), and returns what the older system received.
    /// </summary>
    internal async Task<Forwarded> ForwardedAsync(byte[] request)
    {
        var before = Upstream.Requests;
        var response = await SendAsync(request);
        var echo = Echo.Parse(response);
        var requestId = response.Header("X-Request-Id")!;
        Assert.Matches(GatewayErrors.Ulid(), requestId);
        Assert.Equal(requestId, echo.Header("X-Gravenward-Request-Id"));
        Assert.Equal(RawRequest.ControlValue, echo.Header(RawRequest.ControlHeader));
        var decision = await DecisionAsync(requestId, "allow", "allowed", completes: true);
        Assert.Equal(before + 1, Upstream.Requests);
        Assert.True(Upstream.Saw(requestId), "the older system did not see the request");
        return new Forwarded(requestId, echo, decision);
    }

    /// <summary>
    /// The bypass check of a path alias: <paramref name="aliasTarget"/> is 400 <c>path_rejected</c> and never
    /// forwarded, and the positive control, <paramref name="plainPath"/> that the alias stands for, is 403
    /// <c>explicit_deny</c>.
    /// </summary>
    internal async Task AliasRejectedAsync(string aliasTarget, string plainPath)
    {
        await DeniedAsync(RawRequest.Get(aliasTarget, Token()), 400, "path_rejected");
        await DeniedAsync(RawRequest.Get(plainPath, Token()), 403, "explicit_deny");
    }

    /// <summary>
    /// <paramref name="request"/> is refused by Kestrel itself, before the gateway sees it: a bare 400 with no request
    /// ID and no RTE-11 body, and no decision entry, as AUD-1 counts decisions only and there was none. A control deny
    /// is sent, and its entry awaited, before and after it: the one writer keeps entries in order, so once the first is
    /// in, so is every earlier request's, and once the second is in, any entry of this request would be too. The only
    /// decision entry added in between is the second control's. Nothing reaches the older system.
    /// </summary>
    internal async Task KestrelRefusedAsync(byte[] request)
    {
        await DeniedAsync(RawRequest.Get("/api/records/admin", Token()), 403, "explicit_deny");
        var upstreamBefore = Upstream.Requests;
        var decisionsBefore = DecisionRequestIds();
        var response = await SendAsync(request);

        Assert.Equal(400, response.StatusCode);
        Assert.Null(response.Header("X-Request-Id"));
        Assert.Empty(response.Body);
        var control = await DeniedAsync(RawRequest.Get("/api/records/admin", Token()), 403, "explicit_deny");
        Assert.Equal(control, Assert.Single(DecisionRequestIds().Except(decisionsBefore, StringComparer.Ordinal)));
        Assert.Equal(upstreamBefore, Upstream.Requests);
    }

    /// <summary>The request's decision entry, once written, with the decision and reason checked.</summary>
    internal async Task<JsonObject> DecisionAsync(string requestId, string decision, string reason, bool completes)
    {
        var entries = await AuditLog.ForRequestAsync(
            Gateway.AuditDirectory, requestId, completes, TestContext.Current.CancellationToken);
        var entry = AuditLog.Decision(entries);
        Assert.Equal(decision, Text(entry, "decision"));
        Assert.Equal(reason, Text(entry, "reason"));
        if (!completes)
        {
            Assert.DoesNotContain(entries, AuditLog.IsCompletion);
        }

        return entry;
    }

    private string[] DecisionRequestIds() =>
        [.. AuditLog.Read(Gateway.AuditDirectory).Where(AuditLog.IsDecision).Select(RequestId)];

    private static string RequestId(JsonObject entry) => Text(entry, "request_id");

    private async Task AssertNotForwardedAsync(string requestId, string reason, int upstreamRequestsBefore)
    {
        await DecisionAsync(requestId, "deny", reason, completes: false);
        var outcome = await Gateway.Outcomes.WaitForAsync(requestId, TestContext.Current.CancellationToken);
        Assert.Null(outcome.UpstreamStatus);
        Assert.Equal(upstreamRequestsBefore, Upstream.Requests);
        Assert.False(Upstream.Saw(requestId), "the older system saw the request");
    }
}

/// <summary>What an allowed request's older system received, and its decision entry.</summary>
internal sealed record Forwarded(string RequestId, Echo Echo, JsonObject Decision);

/// <summary>The gateway with no trusted proxy: every peer's forwarded headers are overwritten.</summary>
public sealed class SecurityGateway : SecurityGatewayBase
{
    private protected override IPNetwork[] TrustedProxies => [];
}

/// <summary>The gateway trusting 127.0.0.1, where the tests connect from, as a proxy (RTE-19).</summary>
public sealed class TrustedProxyGateway : SecurityGatewayBase
{
    private protected override IPNetwork[] TrustedProxies => [IPNetwork.Parse("127.0.0.1/32")];
}
