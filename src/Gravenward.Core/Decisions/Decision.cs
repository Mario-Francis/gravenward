using Gravenward.Core.Policy;

namespace Gravenward.Core.Decisions;

public sealed class Decision
{
    private const string _allowed = "allowed";

    private Decision(bool isAllowed, string reason, int statusCode, RoutePolicy? route, PolicyRule? rule, string? operation, Caller? caller)
    {
        IsAllowed = isAllowed;
        Reason = reason;
        StatusCode = statusCode;
        Route = route;
        Rule = rule;
        Operation = operation;
        Caller = caller;
    }

    public bool IsAllowed { get; }

    // "allowed" or a reason code from section 7.4.
    public string Reason { get; }

    public int StatusCode { get; }

    public RoutePolicy? Route { get; }

    // The allow rule that decided an allow, or the deny rule behind explicit_deny; otherwise null.
    public PolicyRule? Rule { get; }

    // The SOAP operation on SOAP routes once the body was read; otherwise null.
    public string? Operation { get; }

    // Null until the caller is known: Anonymous for a public allow, else the caller from step 4.
    public Caller? Caller { get; }

    internal static Decision Allow(RoutePolicy route, PolicyRule rule, string? operation, Caller caller) =>
        new(isAllowed: true, _allowed, statusCode: 200, route, rule, operation, caller);

    internal static Decision Deny(int statusCode, string reason, RoutePolicy? route, PolicyRule? rule, string? operation, Caller? caller)
    {
        // A deny that carries a success status would be forwarded by a careless caller.
        ArgumentOutOfRangeException.ThrowIfLessThan(statusCode, 400);
        ArgumentException.ThrowIfNullOrEmpty(reason);
        return new Decision(isAllowed: false, reason, statusCode, route, rule, operation, caller);
    }
}
