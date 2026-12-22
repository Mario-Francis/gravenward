using System.Globalization;

namespace Gravenward.Cli.Tests;

internal static class CliRunner
{
    public static string SamplePolicy { get; } = Path.Combine(AppContext.BaseDirectory, "TestData", "example.yaml");

    /// <summary>
    /// Runs <c>gravenward policy test</c> with <paramref name="arguments"/> split on spaces. The word <c>{sample}</c>
    /// becomes the sample policy's path and <c>{policy}</c> becomes <paramref name="policyPath"/>, after splitting, so a
    /// path with spaces still works.
    /// </summary>
    public static CliResult PolicyTest(string arguments, string? policyPath = null)
    {
        var args = new List<string> { "policy", "test" };
        foreach (var word in arguments.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            args.Add(word switch
            {
                "{sample}" => SamplePolicy,
                "{policy}" => policyPath ?? throw new ArgumentException("No policy path was given.", nameof(policyPath)),
                _ => word,
            });
        }

        return Run(args);
    }

    public static CliResult Run(IReadOnlyList<string> args)
    {
        using var stdout = new StringWriter(CultureInfo.InvariantCulture);
        using var stderr = new StringWriter(CultureInfo.InvariantCulture);
        var exitCode = CliApp.Run(args, stdout, stderr);
        return new CliResult(exitCode, stdout.ToString(), stderr.ToString());
    }
}

internal sealed record CliResult(int ExitCode, string Stdout, string Stderr)
{
    public IReadOnlyList<string> StderrLines => [.. Stderr.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)];
}
