using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Core.Policy;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.Testing;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.IntegrationTests;

// T13 through the real gateway in front of both samples: one decision entry per request and one completion entry per
// forwarded request (AUD-1, section 4), every field of sections 7.1 and 7.2, no query values or tokens in any entry
// (AUD-11, IDN-8), a token without a subject recorded without one (deferred from T08), trace_id from traceparent, a
// caller that goes away, and headers over the web server's limit refused before any entry (section 7.7). Each test reads
// the entries of its own requests, by request ID or trace ID; the count test and the header test have a gateway of
// their own.
public sealed class RequestAuditTests : IAsyncLifetime
{
    private const string _soap11 = "http://schemas.xmlsoap.org/soap/envelope/";
    private const string _permitsNamespace = "urn:gravenward:samples:legacy-permits";
    private const string _decisionMembers = "decision,hash,instance_id,method,path,policy_hash,prev_hash,reason,request_id,seq,source_ip,ts,type,v";
    private const string _completionMembers = "duration_ms,hash,instance_id,method,path,prev_hash,reason,request_id,route_id,seq,ts,type,v";

    private readonly TestIdentity _identity = new();
    private LegacyRecordsServer? _records;
    private LegacyPermitsServer? _permits;
    private GatewayServer? _gateway;

    private GatewayServer Gateway => _gateway ?? throw new InvalidOperationException("Not started.");

    public async ValueTask InitializeAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        _records = await LegacyRecordsServer.StartAsync(cancellationToken);
        _permits = await LegacyPermitsServer.StartAsync(certificates: null, cancellationToken);
        _gateway = await StartGatewayAsync(cancellationToken);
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

        if (_records is not null)
        {
            await _records.DisposeAsync();
        }

        _identity.Dispose();
        GC.SuppressFinalize(this);
    }

    // AUD-1: counts match the test run.
    [Fact]
    public async Task EveryRequestHasOneDecisionAndEveryForwardedOneACompletion()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var gateway = await StartGatewayAsync(cancellationToken);
        using var client = gateway.CreateClient();
        var token = _identity.Token();
        var forwarded = new List<string>();
        var refused = new List<string>();

        async Task SendOneAsync(HttpRequestMessage request, bool isForwarded)
        {
            using (request)
            {
                using var response = await client.SendAsync(request, cancellationToken);
                var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));
                (isForwarded ? forwarded : refused).Add(requestId);
            }
        }

        async Task SendRawAsync(string request)
        {
            var response = await RawHttp.SendAsync(gateway.MainPort, request, cancellationToken);
            refused.Add(response.Header("X-Request-Id") ?? throw new InvalidOperationException("no request ID"));
        }

        await SendOneAsync(Records(HttpMethod.Get, "/api/records/health", token: null), isForwarded: true);
        await SendOneAsync(Records(HttpMethod.Get, "/api/records/R-2001", token), isForwarded: true);
        await SendOneAsync(Permits(token, "GetPermit"), isForwarded: true);
        await SendOneAsync(Records(HttpMethod.Get, "/api/records/echo/locked", token), isForwarded: false);
        await SendOneAsync(Records(HttpMethod.Get, "/nowhere", token: null), isForwarded: false);
        await SendOneAsync(Records(HttpMethod.Get, "/api/records/echo/x", token: null), isForwarded: false);
        await SendOneAsync(Records(HttpMethod.Get, "/api/records/echo/x", "not-a-token"), isForwarded: false);
        await SendOneAsync(Records(HttpMethod.Get, "/api/records/a;b", token), isForwarded: false);
        await SendOneAsync(Records(HttpMethod.Get, "/api/records/echo/x", _identity.Token(claims => claims.Remove("scp"))), isForwarded: false);
        var mismatch = Permits(token, "GetPermit");
        mismatch.Headers.TryAddWithoutValidation("SOAPAction", $"\"{_permitsNamespace}/DeletePermit\"");
        await SendOneAsync(mismatch, isForwarded: false);
        await SendRawAsync("GET /api/records/health HTTP/1.1\r\nHost: " + SamplesFixture.RecordsHost
            + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
        await SendRawAsync("GET /api/records/health HTTP/1.1\r\nHost: a..b\r\n\r\n");

        var all = forwarded.Concat(refused).ToList();
        var entries = await AuditLog.WaitUntilAsync(
            gateway.AuditDirectory,
            log => log.Count(AuditLog.IsDecision) >= all.Count && log.Count(AuditLog.IsCompletion) >= forwarded.Count,
            cancellationToken);

        // The chain verified as it was read; nothing but the start entries and these.
        Assert.Equal("chain_start,gateway_start", Types(entries.Take(2)));
        Assert.All(entries.Skip(2), entry => Assert.True(AuditLog.IsDecision(entry) || AuditLog.IsCompletion(entry), Text(entry, "type")));
        Assert.Equal(all.Count, entries.Count(AuditLog.IsDecision));
        Assert.Equal(forwarded.Count, entries.Count(AuditLog.IsCompletion));
        foreach (var requestId in refused)
        {
            var own = AuditLog.OfRequest(entries, requestId);
            Assert.Equal("deny", Text(Assert.Single(own), "decision"));
        }

        foreach (var requestId in forwarded)
        {
            var own = AuditLog.OfRequest(entries, requestId);
            Assert.Equal("decision,completion", Types(own));
            Assert.Equal("allow", Text(own[0], "decision"));
            Assert.True(Number(own[0], "seq") < Number(own[1], "seq"));
        }

        Assert.Equal(
            "allowed,allowed,allowed,explicit_deny,no_route,missing_token,invalid_token,path_rejected,no_matching_rule,soap_action_mismatch,upgrade_not_supported,invalid_host",
            Joined(all.Select(requestId => Text(AuditLog.Decision(AuditLog.OfRequest(entries, requestId)), "reason"))));
    }

    // Section 7.1: an allow with a token, and its completion.
    [Fact]
    public async Task AllowWithATokenAndItsCompletionHaveEveryField()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var (requestId, status) = await SendAsync(Records(HttpMethod.Get, "/api/records/R-2001", _identity.Token()));
        Assert.Equal(HttpStatusCode.OK, status);

        var entries = await AuditLog.ForRequestAsync(Gateway.AuditDirectory, requestId, completes: true, cancellationToken);
        var decision = AuditLog.Decision(entries);
        Assert.Equal(Sorted(_decisionMembers + ",caller,route_id,rule_id"), AuditLog.Members(decision));
        Assert.Equal("GET", Text(decision, "method"));
        Assert.Equal("/api/records/R-2001", Text(decision, "path"));
        Assert.Equal("records", Text(decision, "route_id"));
        Assert.Equal("records-read", Text(decision, "rule_id"));
        Assert.Equal("allow", Text(decision, "decision"));
        Assert.Equal("allowed", Text(decision, "reason"));
        Assert.Equal("127.0.0.1", Text(decision, "source_ip"));
        Assert.Equal(PolicyHash(), Text(decision, "policy_hash"));
        // As written: canonical JSON sorts the members (section 7.3).
        Assert.Equal(
            $$"""{"client":"{{TestIdentity.Client}}","issuer":"{{TestIdentity.Name}}","scopes":["records.read","permits.read"],"sub":"{{TestIdentity.Subject}}"}""",
            AuditLog.Json(decision, "caller"));

        var completion = AuditLog.Completion(entries);
        Assert.Equal(Sorted(_completionMembers + ",upstream_status"), AuditLog.Members(completion));
        Assert.Equal("records", Text(completion, "route_id"));
        Assert.Equal("GET", Text(completion, "method"));
        Assert.Equal("/api/records/R-2001", Text(completion, "path"));
        Assert.Equal(200, Number(completion, "upstream_status"));
        Assert.Equal("allowed", Text(completion, "reason"));
        Assert.InRange(Number(completion, "duration_ms"), 0, 30_000);
    }

    [Fact]
    public async Task SoapAllowRecordsItsOperation()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var (requestId, status) = await SendAsync(Permits(_identity.Token(), "GetPermit"));
        Assert.Equal(HttpStatusCode.OK, status);

        var entries = await AuditLog.ForRequestAsync(Gateway.AuditDirectory, requestId, completes: true, cancellationToken);
        Assert.Equal("GetPermit", Text(AuditLog.Decision(entries), "operation"));
        Assert.Equal("permits", Text(AuditLog.Decision(entries), "route_id"));
        Assert.Equal("GetPermit", Text(AuditLog.Completion(entries), "operation"));
    }

    // IDN-7: a public allow is recorded with caller "anonymous", even when a token was sent.
    [Fact]
    public async Task PublicAllowIsAnonymous()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var (requestId, _) = await SendAsync(Records(HttpMethod.Get, "/api/records/health", _identity.Token()));

        var decision = AuditLog.Decision(await AuditLog.ForRequestAsync(Gateway.AuditDirectory, requestId, completes: true, cancellationToken));
        Assert.Equal(Sorted(_decisionMembers + ",caller,route_id,rule_id"), AuditLog.Members(decision));
        Assert.Equal("\"anonymous\"", AuditLog.Json(decision, "caller"));
        Assert.Equal("records-health", Text(decision, "rule_id"));
        Assert.Equal("allow", Text(decision, "decision"));
    }

    [Fact]
    public async Task DenyWithATokenRecordsTheCallerAndTheRule()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var (requestId, status) = await SendAsync(Records(HttpMethod.Get, "/api/records/echo/locked", _identity.Token()));
        Assert.Equal(HttpStatusCode.Forbidden, status);

        var decision = Assert.Single(await AuditLog.ForRequestAsync(Gateway.AuditDirectory, requestId, completes: false, cancellationToken));
        Assert.Equal(Sorted(_decisionMembers + ",caller,route_id,rule_id"), AuditLog.Members(decision));
        Assert.Equal("deny", Text(decision, "decision"));
        Assert.Equal("explicit_deny", Text(decision, "reason"));
        Assert.Equal("locked", Text(decision, "rule_id"));
        Assert.Equal(TestIdentity.Subject, Text(decision["caller"]!.AsObject(), "sub"));
    }

    // A 401 after the issuer was chosen records that issuer only; with no token there is no caller at all.
    [Fact]
    public async Task UnauthorizedRecordsOnlyTheChosenIssuer()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var now = DateTimeOffset.UtcNow;
        var expired = _identity.Token(claims =>
        {
            claims["nbf"] = now.AddMinutes(-30).ToUnixTimeSeconds();
            claims["exp"] = now.AddMinutes(-10).ToUnixTimeSeconds();
        });
        var (expiredId, expiredStatus) = await SendAsync(Records(HttpMethod.Get, "/api/records/echo/x", expired));
        var (missingId, missingStatus) = await SendAsync(Records(HttpMethod.Get, "/api/records/echo/x", token: null));
        Assert.Equal(HttpStatusCode.Unauthorized, expiredStatus);
        Assert.Equal(HttpStatusCode.Unauthorized, missingStatus);

        var withIssuer = Assert.Single(await AuditLog.ForRequestAsync(Gateway.AuditDirectory, expiredId, completes: false, cancellationToken));
        Assert.Equal(Sorted(_decisionMembers + ",caller,route_id"), AuditLog.Members(withIssuer));
        Assert.Equal("expired_token", Text(withIssuer, "reason"));
        Assert.Equal($$"""{"issuer":"{{TestIdentity.Name}}"}""", AuditLog.Json(withIssuer, "caller"));

        var noToken = Assert.Single(await AuditLog.ForRequestAsync(Gateway.AuditDirectory, missingId, completes: false, cancellationToken));
        Assert.Equal(Sorted(_decisionMembers + ",route_id"), AuditLog.Members(noToken));
        Assert.Equal("missing_token", Text(noToken, "reason"));
    }

    [Fact]
    public async Task NoRouteHasNoRouteRuleOrCaller()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var (requestId, status) = await SendAsync(Records(HttpMethod.Get, "/nowhere", _identity.Token()));
        Assert.Equal(HttpStatusCode.NotFound, status);

        var decision = Assert.Single(await AuditLog.ForRequestAsync(Gateway.AuditDirectory, requestId, completes: false, cancellationToken));
        Assert.Equal(Sorted(_decisionMembers), AuditLog.Members(decision));
        Assert.Equal("no_route", Text(decision, "reason"));
        Assert.Equal("/nowhere", Text(decision, "path"));
    }

    // Deferred from T08: a token without a subject signs the caller in; the entry has no sub, and is not anonymous.
    [Fact]
    public async Task TokenWithoutASubjectIsRecordedWithoutOne()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var (requestId, status) = await SendAsync(Records(HttpMethod.Get, "/api/records/R-2001", _identity.Token(claims => claims.Remove("sub"))));
        Assert.Equal(HttpStatusCode.OK, status);

        var decision = AuditLog.Decision(await AuditLog.ForRequestAsync(Gateway.AuditDirectory, requestId, completes: true, cancellationToken));
        var caller = decision["caller"]!.AsObject();
        Assert.Equal("client,issuer,scopes", AuditLog.Members(caller));
        Assert.Equal(TestIdentity.Name, Text(caller, "issuer"));
    }

    // AUD-11, IDN-8: no query value, query name or token text in any line.
    [Fact]
    public async Task NoQueryValuesOrTokensInAnyEntry()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        const string query = "?password=pw-3f9e1c&token=tk-7a2d4b";
        var token = _identity.Token();
        var (allowedId, allowedStatus) = await SendAsync(Records(HttpMethod.Get, "/api/records/R-2001" + query, token));
        var (deniedId, deniedStatus) = await SendAsync(Records(HttpMethod.Get, "/api/records/echo/locked" + query, token));
        var (refusedId, _) = await SendAsync(Records(HttpMethod.Get, "/api/records/echo/x" + query, "Bearer-looking-" + token));
        Assert.Equal(HttpStatusCode.OK, allowedStatus);
        Assert.Equal(HttpStatusCode.Forbidden, deniedStatus);
        await AuditLog.ForRequestAsync(Gateway.AuditDirectory, allowedId, completes: true, cancellationToken);
        await AuditLog.ForRequestAsync(Gateway.AuditDirectory, deniedId, completes: false, cancellationToken);
        await AuditLog.ForRequestAsync(Gateway.AuditDirectory, refusedId, completes: false, cancellationToken);

        var text = string.Concat(LogFiles(Gateway.AuditDirectory).Select(path => File.ReadAllText(path, Encoding.UTF8)));
        string[] secrets = ["pw-3f9e1c", "tk-7a2d4b", "password", "token=", "?", token, .. token.Split('.')];
        foreach (var secret in secrets)
        {
            Assert.DoesNotContain(secret, text, StringComparison.Ordinal);
        }

        var entries = AuditLog.Read(Gateway.AuditDirectory);
        Assert.Equal("/api/records/R-2001", Text(AuditLog.Decision(AuditLog.OfRequest(entries, allowedId)), "path"));
        Assert.Equal("/api/records/R-2001", Text(AuditLog.Completion(AuditLog.OfRequest(entries, allowedId)), "path"));
    }

    // Section 7.2, TEL-1: trace_id from a valid traceparent, in both entries; none from an invalid one.
    [Fact]
    public async Task TraceIdComesFromAValidTraceparent()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var traced = Records(HttpMethod.Get, "/api/records/R-2001", _identity.Token());
        traced.Headers.TryAddWithoutValidation("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        var invalid = Records(HttpMethod.Get, "/api/records/R-2001", _identity.Token());
        invalid.Headers.TryAddWithoutValidation("traceparent", "00-00000000000000000000000000000000-00f067aa0ba902b7-01");
        var (tracedId, _) = await SendAsync(traced);
        var (invalidId, _) = await SendAsync(invalid);

        var entries = await AuditLog.ForRequestAsync(Gateway.AuditDirectory, tracedId, completes: true, cancellationToken);
        Assert.All(entries, entry => Assert.Equal("4bf92f3577b34da6a3ce929d0e0e4736", Text(entry, "trace_id")));
        var untraced = await AuditLog.ForRequestAsync(Gateway.AuditDirectory, invalidId, completes: true, cancellationToken);
        Assert.All(untraced, entry => Assert.False(entry.ContainsKey("trace_id")));
    }

    // A caller that goes away while its request is with the older system: the completion says so.
    [Fact]
    public async Task CallerThatGoesAwayIsRecordedAsClientAborted()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var traceId = Convert.ToHexStringLower(Guid.NewGuid().ToByteArray());
        using var client = Gateway.CreateClient();
        using var request = Records(HttpMethod.Get, "/api/records/slow?delay_ms=20000", _identity.Token());
        request.Headers.TryAddWithoutValidation("traceparent", $"00-{traceId}-00f067aa0ba902b7-01");
        using var abort = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var sending = client.SendAsync(request, abort.Token);

        // The decision entry is written before the request is forwarded.
        await AuditLog.WaitUntilAsync(Gateway.AuditDirectory, log => log.Any(entry => IsTraced(entry, traceId)), cancellationToken);
        await Task.Delay(200, cancellationToken);
        await abort.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);

        var entries = await AuditLog.WaitUntilAsync(
            Gateway.AuditDirectory, log => log.Count(entry => IsTraced(entry, traceId)) == 2, cancellationToken);
        var completion = Assert.Single(entries, entry => IsTraced(entry, traceId) && AuditLog.IsCompletion(entry));
        Assert.Equal("client_aborted", Text(completion, "reason"));
        Assert.False(completion.ContainsKey("upstream_status"));
    }

    // Section 7.7: claims are recorded as they are, so an entry's size is bounded by the web server's 32 KB limit on all
    // request headers, which the gateway keeps. A request over it is refused by the web server, so it has no entry.
    [Fact]
    public async Task HeadersOverTheWebServersLimitAreRefusedBeforeAnyEntry()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var gateway = await StartGatewayAsync(cancellationToken);
        var limits = gateway.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value.Limits;
        Assert.Equal(32 * 1024, limits.MaxRequestHeadersTotalSize);

        var oversized = await RawHttp.SendAsync(
            gateway.MainPort,
            "GET /api/records/health HTTP/1.1\r\nHost: " + SamplesFixture.RecordsHost
                + "\r\nX-Padding: " + new string('a', 33 * 1024) + "\r\nConnection: close\r\n\r\n",
            cancellationToken);

        Assert.Equal(431, oversized.StatusCode);
        Assert.Null(oversized.Header("X-Request-Id"));

        // A request after it has the first decision entry, so the refused one left none.
        using var client = gateway.CreateClient();
        using var after = Records(HttpMethod.Get, "/nowhere", token: null);
        using var response = await client.SendAsync(after, cancellationToken);
        var requestId = Assert.Single(response.Headers.GetValues("X-Request-Id"));
        var entries = await AuditLog.WaitUntilAsync(
            gateway.AuditDirectory, log => AuditLog.OfRequest(log, requestId).Count == 1, cancellationToken);
        Assert.Equal("chain_start,gateway_start,decision", Types(entries));
    }

    private static bool IsTraced(JsonObject entry, string traceId) =>
        entry.TryGetPropertyValue("trace_id", out var value) && value?.GetValue<string>() == traceId;

    private static string Sorted(string members) => Joined(members.Split(',').Order(StringComparer.Ordinal));

    private string PolicyHash() => PolicyLoader.Parse(PolicyYaml(_records!.Address, _permits!.HttpAddress), "any-name.yaml").Sha256;

    private static HttpRequestMessage Records(HttpMethod method, string path, string? token)
    {
        var request = new HttpRequestMessage(method, new Uri(path, UriKind.Relative));
        request.Headers.Host = SamplesFixture.RecordsHost;
        if (token is not null)
        {
            request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
        }

        return request;
    }

    private static HttpRequestMessage Permits(string token, string operation)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/PermitService.asmx", UriKind.Relative))
        {
            Content = new StringContent(
                $"""<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{_soap11}"><soap:Body><{operation} xmlns="{_permitsNamespace}"><PermitId>P-1001</PermitId></{operation}></soap:Body></soap:Envelope>""",
                Encoding.UTF8,
                "text/xml"),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    private static string PolicyYaml(Uri records, Uri permits) => SamplesFixture.Policy(records, permits);

    private Task<GatewayServer> StartGatewayAsync(CancellationToken cancellationToken) =>
        GatewayServer.StartAsync(PolicyYaml(_records!.Address, _permits!.HttpAddress), _identity, cancellationToken);

    private async Task<(string RequestId, HttpStatusCode Status)> SendAsync(HttpRequestMessage request)
    {
        using (request)
        {
            using var client = Gateway.CreateClient();
            using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
            return (Assert.Single(response.Headers.GetValues("X-Request-Id")), response.StatusCode);
        }
    }
}
