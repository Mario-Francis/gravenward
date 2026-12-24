using System.Text;
using Gravenward.Core.Paths;
using Gravenward.Gateway.IntegrationTests.Support;
using Gravenward.SecurityTests.Support;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.SecurityTests.Fuzzing;

// TST-6 (Should): a few hundred random raw targets through the real gateway on Kestrel. No answer is a 5xx; every
// request the older system received has a path that passes POL-7 and equals the path the decision entry recorded as
// matched, and the query as sent (RTE-3); and only an answer of the gateway's own carries a request ID, Kestrel's bare
// 400 none.
public sealed class WireFuzzTests(SecurityGateway gateway) : IClassFixture<SecurityGateway>
{
    private const string _property = "wire-targets";

    private static readonly int[] _expectedStatuses = [200, 400, 403, 404];

    // Raw bytes that Kestrel refuses, now and then, so that both of its answers come up.
    private static readonly string[] _rawExtras = ["\u0001", "\u007F", "\u00FF", "\u00C3\u00BC"];

    [Fact]
    public async Task ForwardedPathsPassThePathCheckAndAreTheMatchedPaths()
    {
        var token = gateway.Token();
        var sent = new List<(int Iteration, byte[] Target, string? RequestId, int Status)>();
        for (var iteration = 0; iteration < Fuzz.WireRequests(300); iteration++)
        {
            var random = Fuzz.RandomFor(_property, iteration);
            var target = PathInputs.RawPath(random, random.Next(4) == 0 ? "/api/short" : "/api/records");
            if (random.Next(15) == 0)
            {
                target += _rawExtras[random.Next(_rawExtras.Length)];
            }

            if (random.Next(10) == 0)
            {
                target += "?q=" + PathInputs.RawPath(random, string.Empty);
            }

            var bytes = Encoding.Latin1.GetBytes(target);
            RawResponse response;
            try
            {
                response = await gateway.SendAsync(RawRequest.GetBytes(bytes, token));
                Assert.Contains(response.StatusCode, _expectedStatuses);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                throw Fuzz.Failure(_property, iteration, Describe(bytes), smallestInput: null, ex);
            }

            sent.Add((iteration, bytes, response.Header("X-Request-Id"), response.StatusCode));
        }

        var answered = sent.Where(request => request.RequestId is not null).ToList();
        var entries = await AuditLog.WaitUntilAsync(
            gateway.Gateway.AuditDirectory,
            all => answered.All(request => all.Any(entry => AuditLog.IsDecision(entry)
                && Text(entry, "request_id") == request.RequestId)),
            TestContext.Current.CancellationToken);
        var decisions = entries
            .Where(AuditLog.IsDecision)
            .ToDictionary(entry => Text(entry, "request_id"), StringComparer.Ordinal);
        var received = gateway.Upstream.Received.ToDictionary(request => request.RequestId, StringComparer.Ordinal);

        foreach (var request in sent)
        {
            try
            {
                if (request.RequestId is not { } requestId)
                {
                    // Kestrel's own 400: nothing reached the gateway's pipeline.
                    Assert.Equal(400, request.Status);
                    continue;
                }

                var decision = decisions[requestId];
                var forwarded = received.TryGetValue(requestId, out var upstream);
                Assert.Equal(request.Status == 200, forwarded);
                Assert.Equal(forwarded ? "allow" : "deny", Text(decision, "decision"));
                if (forwarded)
                {
                    var shortNames = Text(decision, "route_id") == "short-names";
                    Assert.True(PathCheck.IsAllowed(upstream!.Path, shortNames), "the forwarded path fails POL-7");
                    Assert.Equal(Text(decision, "path"), upstream.Path);
                    Assert.Equal(Query(Encoding.Latin1.GetString(request.Target)), Query(upstream.RawTarget));
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                throw Fuzz.Failure(_property, request.Iteration, Describe(request.Target), smallestInput: null, ex);
            }
        }
    }

    // The query with its '?', or empty. A forwarded target holds only printable ASCII, which the gateway passes on as
    // it is.
    private static string Query(string target)
    {
        var start = target.IndexOf('?', StringComparison.Ordinal);
        return start < 0 ? string.Empty : target[start..];
    }

    // Each byte as a Latin-1 character, so a raw byte above 0x7F shows as \u00XX.
    private static string Describe(byte[] target) => Fuzz.Escape(Encoding.Latin1.GetString(target));
}
