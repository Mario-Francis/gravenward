namespace Gravenward.Core.Policy;

/// <summary>Claim names per identity part (IDN-6). In each list, the first claim present in the token is used.</summary>
public sealed class ClaimMapping
{
    private static readonly string[] _defaultSubject = ["sub"];
    private static readonly string[] _defaultClient = ["azp", "appid", "client_id"];
    private static readonly string[] _defaultRoles = ["roles"];
    private static readonly string[] _defaultScopes = ["scp", "scope"];

    internal ClaimMapping()
    {
    }

    public static ClaimMapping Defaults { get; } = new()
    {
        Subject = Array.AsReadOnly(_defaultSubject),
        Client = Array.AsReadOnly(_defaultClient),
        Roles = Array.AsReadOnly(_defaultRoles),
        Scopes = Array.AsReadOnly(_defaultScopes),
    };

    public required IReadOnlyList<string> Subject { get; init; }

    public required IReadOnlyList<string> Client { get; init; }

    /// <summary>A string value is split on spaces; a JSON array is used as is.</summary>
    public required IReadOnlyList<string> Roles { get; init; }

    /// <summary>A string value is split on spaces; a JSON array is used as is.</summary>
    public required IReadOnlyList<string> Scopes { get; init; }
}
