namespace Gravenward.Core.Policy;

/// <summary>Which load-time checks <see cref="PolicyLoader"/> runs.</summary>
internal sealed class PolicyLoadOptions
{
    /// <summary>Every POL-9 check.</summary>
    public static PolicyLoadOptions Default { get; } = new();

    /// <summary>
    /// Whether each <c>upstream_ca_file</c> must exist and parse. <c>gravenward policy test</c> turns this off (POL-10);
    /// the value must still be a non-empty string on an https:// upstream. The gateway always checks.
    /// </summary>
    public bool CheckUpstreamCaFiles { get; init; } = true;
}
