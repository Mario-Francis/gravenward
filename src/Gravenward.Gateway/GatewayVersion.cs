using Gravenward.Core;

namespace Gravenward.Gateway;

/// <summary>OPS-5: <c>--version</c> prints the same line as <c>gravenward --version</c>.</summary>
internal static class GatewayVersion
{
    /// <returns>True when the arguments asked for the version and it was printed.</returns>
    public static bool TryPrint(IReadOnlyList<string> args, TextWriter output)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);

        if (args.Count != 1 || !string.Equals(args[0], "--version", StringComparison.Ordinal))
        {
            return false;
        }

        output.WriteLine(BuildInfo.VersionLine);
        return true;
    }
}
