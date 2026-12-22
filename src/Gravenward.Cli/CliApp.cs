using Gravenward.Core;

namespace Gravenward.Cli;

internal static class CliApp
{
    public const int UsageError = 2;

    /// <returns>The process exit code.</returns>
    public static int Run(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);

        // OPS-5
        if (args.Count == 1 && string.Equals(args[0], "--version", StringComparison.Ordinal))
        {
            stdout.WriteLine(BuildInfo.VersionLine);
            return 0;
        }

        // Exit code 2 means a usage error (VER-4).
        stderr.WriteLine("gravenward: no commands are available yet.");
        return UsageError;
    }
}
