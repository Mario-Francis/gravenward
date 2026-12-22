using System.Collections.Frozen;
using Gravenward.Core.Paths;
using Gravenward.Core.Policy;
using Gravenward.Core.Soap;

namespace Gravenward.Core.Decisions;

// Section 6.3 steps 1 to 6. Step 7 (the audit entry) belongs to the caller.
public sealed class DecisionEngine
{
    private const string _invalidHost = "invalid_host";
    private const string _noRoute = "no_route";
    private const string _pathRejected = "path_rejected";
    private const string _explicitDeny = "explicit_deny";
    private const string _noMatchingRule = "no_matching_rule";
    private const string _internalError = "internal_error";
    private const string _invalidSoapRequest = "invalid_soap_request";
    private const string _post = "POST";

    private readonly FrozenDictionary<string, CompiledRoute[]> _routesByHost;
    private readonly CompiledRoute[] _hostlessRoutes;
    private readonly Action<DecisionStage>? _faultHook;

    public DecisionEngine(GatewayPolicy policy)
        : this(policy, faultHook: null)
    {
    }

    internal DecisionEngine(GatewayPolicy policy, Action<DecisionStage>? faultHook)
    {
        ArgumentNullException.ThrowIfNull(policy);

        var byHost = new Dictionary<string, List<CompiledRoute>>(StringComparer.OrdinalIgnoreCase);
        var hostless = new List<CompiledRoute>();
        foreach (var route in policy.Routes)
        {
            var compiled = new CompiledRoute(route);
            if (route.Host is null)
            {
                hostless.Add(compiled);
            }
            else if (byHost.TryGetValue(route.Host, out var group))
            {
                group.Add(compiled);
            }
            else
            {
                byHost.Add(route.Host, [compiled]);
            }
        }

        _routesByHost = byHost.ToFrozenDictionary(
            pair => pair.Key, pair => LongestPrefixFirst(pair.Value), StringComparer.OrdinalIgnoreCase);
        _hostlessRoutes = LongestPrefixFirst(hostless);
        _faultHook = faultHook;
    }

    public async Task<Decision> DecideAsync(
        DecisionRequest request, ICallerAuthenticator authenticator, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(authenticator);

        RoutePolicy? route = null;
        string? operation = null;
        Caller? caller = null;
        try
        {
            Enter(DecisionStage.Route);
            if (RequestHost.Normalize(request.Host) is not { } host)
            {
                return Decision.Deny(400, _invalidHost, route: null, rule: null, operation: null, caller: null);
            }

            var compiled = FindRoute(host, request.Path);
            if (compiled is null)
            {
                return Decision.Deny(404, _noRoute, route: null, rule: null, operation: null, caller: null);
            }

            route = compiled.Route;

            Enter(DecisionStage.Path);
            if (request.RawPathRejected || !PathCheck.IsAllowed(request.Path, route.AllowTildeDigit))
            {
                return Decision.Deny(400, _pathRejected, route, rule: null, operation: null, caller: null);
            }

            if (route.Protocol == RouteProtocol.Soap)
            {
                Enter(DecisionStage.Soap);
                if (request.SoapOperation is { } givenOperation)
                {
                    // POL-10: the envelope and action checks are not run. The method check needs no body, so a request
                    // the gateway would refuse as non-POST is still refused.
                    if (!string.Equals(request.Method, _post, StringComparison.Ordinal))
                    {
                        return Decision.Deny(400, _invalidSoapRequest, route, rule: null, operation: null, caller: null);
                    }

                    operation = givenOperation;
                }
                else
                {
                    var soap = request.ContentTypeLines > 1 || request.SoapActionLines > 1
                        ? SoapReadResult.Failure(SoapReadOutcome.InvalidSoapRequest, version: null)
                        : await SoapOperationReader.ReadAsync(
                            request.Method,
                            request.ContentType,
                            request.SoapAction,
                            request.Body ?? Stream.Null,
                            route.MaxBodyBytes,
                            cancellationToken);
                    if (soap.ErrorCode is { } soapError)
                    {
                        return Decision.Deny(soap.StatusCode, soapError, route, rule: null, operation: null, caller: null);
                    }

                    operation = soap.Operation ?? throw new InvalidOperationException("The SOAP reader succeeded without an operation.");
                }
            }

            Enter(DecisionStage.Public);
            var matching = compiled.MatchingRules(request.Method, request.Path, operation);
            if (PublicAllow(matching) is { } publicRule)
            {
                // IDN-7: the authenticator is not called, so a token sent here is never validated.
                return Decision.Allow(route, publicRule, operation, Caller.Anonymous);
            }

            Enter(DecisionStage.Authenticate);
            var authentication = await authenticator.AuthenticateAsync(cancellationToken)
                ?? throw new InvalidOperationException("The authenticator returned no result.");
            if (!authentication.Succeeded)
            {
                return Decision.Deny(authentication.StatusCode, authentication.FailureReason, route, rule: null, operation, caller: null);
            }

            caller = authentication.Caller;

            Enter(DecisionStage.Rules);
            return Evaluate(matching, route, operation, caller);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            // NFR-2: fail closed.
            return Decision.Deny(503, _internalError, route, rule: null, operation, caller);
        }
    }

    private void Enter(DecisionStage stage) => _faultHook?.Invoke(stage);

    private CompiledRoute? FindRoute(string host, string path)
    {
        if (_routesByHost.TryGetValue(host, out var hostRoutes) && FirstPrefixMatch(hostRoutes, path) is { } hostRoute)
        {
            return hostRoute;
        }

        return FirstPrefixMatch(_hostlessRoutes, path);
    }

    private static CompiledRoute? FirstPrefixMatch(CompiledRoute[] longestFirst, string path)
    {
        foreach (var candidate in longestFirst)
        {
            if (PathPrefix.Matches(candidate.Route.PathPrefix, path, candidate.Route.CaseSensitivePaths))
            {
                return candidate;
            }
        }

        return null;
    }

    private static CompiledRoute[] LongestPrefixFirst(List<CompiledRoute> routes) =>
        [.. routes.OrderByDescending(route => route.PrefixLength)];

    private static PolicyRule? PublicAllow(List<PolicyRule> matching)
    {
        PolicyRule? publicAllow = null;
        foreach (var rule in matching)
        {
            if (rule.Effect == RuleEffect.Deny && rule.Requirement is null)
            {
                return null;
            }

            if (publicAllow is null && rule.Effect == RuleEffect.Allow && rule.IsPublic)
            {
                publicAllow = rule;
            }
        }

        return publicAllow;
    }

    private static Decision Evaluate(List<PolicyRule> matching, RoutePolicy route, string? operation, Caller caller)
    {
        PolicyRule? firstAllow = null;
        foreach (var rule in matching)
        {
            if (rule.Effect == RuleEffect.Deny)
            {
                if (rule.Requirement is null || Meets(rule.Requirement, caller))
                {
                    return Decision.Deny(403, _explicitDeny, route, rule, operation, caller);
                }

                continue;
            }

            // A public allow has no require and only applies at step 3, so it never qualifies here.
            if (firstAllow is null && rule.Requirement is { } requirement && Meets(requirement, caller))
            {
                firstAllow = rule;
            }
        }

        return firstAllow is null
            ? Decision.Deny(403, _noMatchingRule, route, rule: null, operation, caller)
            : Decision.Allow(route, firstAllow, operation, caller);
    }

    // POL-5: every condition type that is set must hold; within a list, any one value is enough.
    private static bool Meets(RuleRequirement requirement, Caller caller)
    {
        if (requirement.Roles is { } roles && !ContainsAny(caller.Roles, roles))
        {
            return false;
        }

        if (requirement.Scopes is { } scopes && !ContainsAny(caller.Scopes, scopes))
        {
            return false;
        }

        if (requirement.Clients is { } clients && (caller.Client is not { } client || !Contains(clients, client)))
        {
            return false;
        }

        return requirement.Issuer is null || string.Equals(caller.Issuer, requirement.Issuer, StringComparison.Ordinal);
    }

    private static bool ContainsAny(IReadOnlyList<string> held, IReadOnlyList<string> wanted)
    {
        foreach (var value in wanted)
        {
            if (Contains(held, value))
            {
                return true;
            }
        }

        return false;
    }

    private static bool Contains(IReadOnlyList<string> values, string value)
    {
        foreach (var candidate in values)
        {
            if (string.Equals(candidate, value, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private sealed class CompiledRoute
    {
        public CompiledRoute(RoutePolicy route)
        {
            Route = route;
            PrefixLength = PathPrefix.Normalize(route.PathPrefix).Length;
            Rules = [.. route.Rules.Select(rule => new CompiledRule(rule))];
        }

        public RoutePolicy Route { get; }

        public int PrefixLength { get; }

        public CompiledRule[] Rules { get; }

        public List<PolicyRule> MatchingRules(string method, string path, string? operation)
        {
            var matching = new List<PolicyRule>(Rules.Length);
            foreach (var rule in Rules)
            {
                if (rule.Matches(method, path, operation, Route.CaseSensitivePaths))
                {
                    matching.Add(rule.Rule);
                }
            }

            return matching;
        }
    }

    private sealed class CompiledRule
    {
        // HTTP methods are case-sensitive, and SOAP operations compare case-sensitively (section 6.2).
        private readonly FrozenSet<string>? _methods;
        private readonly PathPattern? _path;
        private readonly FrozenSet<string>? _operations;

        public CompiledRule(PolicyRule rule)
        {
            Rule = rule;
            _methods = rule.Methods?.ToFrozenSet(StringComparer.Ordinal);
            _path = rule.Path is null ? null : PathPattern.Parse(rule.Path);
            _operations = rule.SoapOperations?.ToFrozenSet(StringComparer.Ordinal);
        }

        public PolicyRule Rule { get; }

        public bool Matches(string method, string path, string? operation, bool caseSensitivePaths)
        {
            if (_methods is not null && !_methods.Contains(method))
            {
                return false;
            }

            if (_path is not null && !_path.Matches(path, caseSensitivePaths))
            {
                return false;
            }

            return _operations is null || (operation is not null && _operations.Contains(operation));
        }
    }
}
