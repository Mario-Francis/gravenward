using Gravenward.Core.Decisions;
using Gravenward.Core.Paths;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Pipeline;

namespace Gravenward.SecurityTests.Fuzzing;

// TST-6 (Should): fuzzing of the path parsers, PathCheck (POL-7 on the decoded path), RawTargetCheck (POL-7 on the raw
// target) and the decision engine's path step, against invariants and against PathRules, POL-7 written out again.
public sealed class PathFuzzTests
{
    private const string _host = "gateway.example.test";

    private static readonly GatewayPolicy _policy = PolicyLoader.Parse(
        """
        version: 1
        routes:
          - id: plain
            match: { path_prefix: /r }
            upstream: http://127.0.0.1:9
            protocol: http
            rules:
              - { id: open, effect: allow, path: /r/**, public: true }
          - id: short-names
            match: { path_prefix: /r/t }
            upstream: http://127.0.0.1:9
            protocol: http
            allow_tilde_digit: true
            rules:
              - { id: open-short, effect: allow, path: /r/t/**, public: true }
        """,
        "path-fuzz-policy.yaml");

    private static readonly string[] _prefixes = ["/r", "/R", "/r/t", "/r/T", "", "/x"];

    // Nothing throws, the answer is the same twice, and it agrees with PathRules both with and without
    // allow_tilde_digit; with it the allowed paths are a superset that differs only by 8.3 short names.
    [Fact]
    public async Task PathCheckAgreesWithTheRequirement()
    {
        await Fuzz.CheckAsync(
            "path-check",
            20_000,
            PathInputs.DecodedPath,
            Fuzz.Escape,
            path =>
            {
                var strict = PathCheck.Check(path, allowTildeDigit: false);
                var loose = PathCheck.Check(path, allowTildeDigit: true);
                Assert.Equal(strict, PathCheck.Check(path, allowTildeDigit: false));
                Assert.Equal(loose, PathCheck.Check(path, allowTildeDigit: true));
                Assert.Equal(PathRules.IsAllowed(path, allowTildeDigit: false), strict == PathCheckResult.Allowed);
                Assert.Equal(PathRules.IsAllowed(path, allowTildeDigit: true), loose == PathCheckResult.Allowed);
                if (strict == PathCheckResult.Allowed)
                {
                    Assert.Equal(PathCheckResult.Allowed, loose);
                }
                else if (loose == PathCheckResult.Allowed)
                {
                    Assert.Equal(PathCheckResult.ShortName, strict);
                }
            },
            Fuzz.ShrinkText);
    }

    // Nothing throws, the answer is the same twice, a target with no '%' is rejected exactly when a segment of its path
    // is '.' or '..', and every target agrees with PathRules' restatement of the rule, which decodes each segment once.
    [Fact]
    public async Task RawTargetCheckFindsEveryDotSegment()
    {
        await Fuzz.CheckAsync(
            "raw-target-check",
            20_000,
            random => random.Next(10) switch
            {
                0 => "http://gateway.example.test" + PathInputs.RawPath(random, string.Empty),
                1 => PathInputs.RawPath(random, string.Empty) + "?q=" + PathInputs.RawPath(random, string.Empty),
                _ => PathInputs.RawPath(random, "/r"),
            },
            Fuzz.Escape,
            target =>
            {
                var rejected = RawTargetCheck.IsRejected(target);
                Assert.Equal(rejected, RawTargetCheck.IsRejected(target));
                if (target.StartsWith('/') && !target.Contains('%', StringComparison.Ordinal))
                {
                    var path = target.Split('?', '#')[0];
                    Assert.Equal(path.Split('/').Any(segment => segment is "." or ".."), rejected);
                }

                Assert.Equal(PathRules.IsRawTargetRejected(target), rejected);
            },
            Fuzz.ShrinkText);
    }

    // The engine gives path_rejected exactly when a route matched and the path check (with that route's
    // allow_tilde_digit) or the raw target check rejected the path; otherwise the public rule allows it. Never an
    // internal_error, and the same decision twice.
    [Fact]
    public async Task DecisionEngineRejectsAtThePathStepExactlyWhenTheCheckDoes()
    {
        var engine = new DecisionEngine(_policy);
        var cancellationToken = TestContext.Current.CancellationToken;
        await Fuzz.CheckAsync(
            "decision-engine-path",
            5_000,
            random => (
                Path: _prefixes[random.Next(_prefixes.Length)] + PathInputs.DecodedPath(random),
                RawRejected: random.Next(8) == 0),
            input => Fuzz.Escape(input.Path) + (input.RawRejected ? " with the raw target rejected" : string.Empty),
            async input =>
            {
                var request = new DecisionRequest
                {
                    Host = _host,
                    Method = "GET",
                    Path = input.Path,
                    RawPathRejected = input.RawRejected,
                };
                var decision = await engine.DecideAsync(request, NoAuthentication.Instance, cancellationToken);
                var again = await engine.DecideAsync(request, NoAuthentication.Instance, cancellationToken);

                Assert.Equal(decision.Reason, again.Reason);
                Assert.NotEqual("internal_error", decision.Reason);
                if (decision.Reason == "no_route")
                {
                    Assert.Null(decision.Route);
                    return;
                }

                var route = decision.Route;
                Assert.NotNull(route);
                var rejected = input.RawRejected || !PathCheck.IsAllowed(input.Path, route.AllowTildeDigit);
                Assert.Equal(rejected ? "path_rejected" : "allowed", decision.Reason);
            });
    }

    // Public rules never ask for a token, so a call here is a fault.
    private sealed class NoAuthentication : ICallerAuthenticator
    {
        public static readonly NoAuthentication Instance = new();

        public Task<AuthenticationResult> AuthenticateAsync(CancellationToken cancellationToken) =>
            throw new InvalidOperationException("A public rule asked for a token.");
    }
}
