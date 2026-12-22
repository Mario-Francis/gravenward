namespace Gravenward.Core.Policy;

/// <summary>
/// The claim names an issuer's tokens use for each part of the caller's identity (IDN-6, section 6.2).
/// Each list is in order of preference: the first claim present in the token is used.
/// </summary>
public sealed class ClaimMapping
{
    private static readonly string[] _defaultSubject = ["sub"];
    private static readonly string[] _defaultClient = ["azp", "appid", "client_id"];
    private static readonly string[] _defaultRoles = ["roles"];
    private static readonly string[] _defaultScopes = ["scp", "scope"];

    internal ClaimMapping()
    {
    }

    /// <summary>The IDN-6 defaults: subject <c>sub</c>; client <c>azp</c>, <c>appid</c>, <c>client_id</c>; roles <c>roles</c>; scopes <c>scp</c>, <c>scope</c>.</summary>
    public static ClaimMapping Defaults { get; } = new()
    {
        Subject = Array.AsReadOnly(_defaultSubject),
        Client = Array.AsReadOnly(_defaultClient),
        Roles = Array.AsReadOnly(_defaultRoles),
        Scopes = Array.AsReadOnly(_defaultScopes),
    };

    /// <summary>Claims that may hold the subject.</summary>
    public required IReadOnlyList<string> Subject { get; init; }

    /// <summary>Claims that may hold the client ID.</summary>
    public required IReadOnlyList<string> Client { get; init; }

    /// <summary>Claims that may hold the roles. A string value is split on spaces; a JSON array is used as is.</summary>
    public required IReadOnlyList<string> Roles { get; init; }

    /// <summary>Claims that may hold the scopes. A string value is split on spaces; a JSON array is used as is.</summary>
    public required IReadOnlyList<string> Scopes { get; init; }
}
