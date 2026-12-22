namespace Gravenward.Core.Decisions;

public sealed class Caller
{
    private Caller()
    {
        IsAnonymous = true;
        Issuer = string.Empty;
        Roles = [];
        Scopes = [];
    }

    public Caller(string issuer, string? subject, string? client, IReadOnlyList<string> roles, IReadOnlyList<string> scopes)
    {
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        ArgumentNullException.ThrowIfNull(roles);
        ArgumentNullException.ThrowIfNull(scopes);

        Issuer = issuer;
        Subject = subject;
        Client = client;
        Roles = [.. roles];
        Scopes = [.. scopes];
    }

    // IDN-7: public requests carry no identity; audit logs the caller as "anonymous" (7.2).
    public static Caller Anonymous { get; } = new();

    public bool IsAnonymous { get; }

    // The issuer's name in the policy file, not its URL. Empty for Anonymous.
    public string Issuer { get; }

    public string? Subject { get; }

    public string? Client { get; }

    public IReadOnlyList<string> Roles { get; }

    public IReadOnlyList<string> Scopes { get; }
}
