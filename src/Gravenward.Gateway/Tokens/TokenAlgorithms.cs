using System.Collections.ObjectModel;

namespace Gravenward.Gateway.Tokens;

/// <summary>IDN-4: asymmetric algorithms only.</summary>
internal static class TokenAlgorithms
{
    private static readonly string[] _allowed = ["RS256", "RS384", "RS512", "PS256", "ES256", "ES384"];

    public static ReadOnlyCollection<string> Allowed { get; } = Array.AsReadOnly(_allowed);

    public static bool IsAllowed(string algorithm) => Array.IndexOf(_allowed, algorithm) >= 0;
}
