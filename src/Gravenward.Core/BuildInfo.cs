using System.Reflection;

namespace Gravenward.Core;

/// <summary>
/// The version, commit and build date of this build (OPS-5), shared by <c>gravenward --version</c>, the gateway's
/// <c>--version</c> and <c>gateway_start</c>. Set by Gravenward.Core.csproj.
/// </summary>
public static class BuildInfo
{
    internal const string CommitKey = "GravenwardCommit";
    internal const string BuildDateKey = "GravenwardBuildDate";

    private const string _unknown = "unknown";

    private static readonly Assembly _assembly = typeof(BuildInfo).Assembly;

    public static string Version { get; } =
        OrUnknown(WithoutSourceRevision(_assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion));

    public static string Commit { get; } = OrUnknown(Metadata(_assembly, CommitKey));

    /// <summary>UTC, <c>yyyy-MM-ddTHH:mm:ssZ</c>.</summary>
    public static string BuildDate { get; } = OrUnknown(Metadata(_assembly, BuildDateKey));

    /// <summary><c>gravenward {Version} (commit {Commit}, built {BuildDate})</c>.</summary>
    public static string VersionLine { get; } = Describe(Version, Commit, BuildDate);

    internal static string Describe(string? version, string? commit, string? buildDate) =>
        $"gravenward {OrUnknown(version)} (commit {OrUnknown(commit)}, built {OrUnknown(buildDate)})";

    // The SDK appends "+<full commit>" to the informational version when it knows the commit.
    internal static string? WithoutSourceRevision(string? informationalVersion)
    {
        if (informationalVersion is null)
        {
            return null;
        }

        var plus = informationalVersion.IndexOf('+', StringComparison.Ordinal);
        return plus < 0 ? informationalVersion : informationalVersion[..plus];
    }

    internal static string? Metadata(Assembly assembly, string key)
    {
        foreach (var attribute in assembly.GetCustomAttributes<AssemblyMetadataAttribute>())
        {
            if (string.Equals(attribute.Key, key, StringComparison.Ordinal))
            {
                return attribute.Value;
            }
        }

        return null;
    }

    private static string OrUnknown(string? value) => string.IsNullOrWhiteSpace(value) ? _unknown : value.Trim();
}
