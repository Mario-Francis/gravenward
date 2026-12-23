using Gravenward.Core;

namespace Gravenward.Cli;

internal static class CliApp
{
    public const int Mismatch = 1;

    /// <summary>VER-4: <c>gravenward verify</c> found a problem.</summary>
    public const int ProblemFound = 1;

    public const int UsageError = 2;

    public const string NoCommandMessage =
        "gravenward: expected a command: --version, verify or policy test (see 'gravenward verify --help' or 'gravenward policy test --help')";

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

        // VER-1
        if (args.Count >= 1 && string.Equals(args[0], "verify", StringComparison.Ordinal))
        {
            return VerifyCommand.Run([.. args.Skip(1)], stdout, stderr);
        }

        // POL-10
        if (args.Count >= 2
            && string.Equals(args[0], "policy", StringComparison.Ordinal)
            && string.Equals(args[1], "test", StringComparison.Ordinal))
        {
            return PolicyTestCommand.Run([.. args.Skip(2)], stdout, stderr);
        }

        // Exit code 2 means a usage error (VER-4).
        stderr.WriteLine(NoCommandMessage);
        return UsageError;
    }
}
