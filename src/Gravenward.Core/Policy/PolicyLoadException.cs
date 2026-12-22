using System.Globalization;

namespace Gravenward.Core.Policy;

/// <summary>
/// POL-9. The message never contains file content beyond the offending key name, ID or value.
/// </summary>
public sealed class PolicyLoadException : Exception
{
    public PolicyLoadException()
        : this(string.Empty, null, "the policy file could not be loaded")
    {
    }

    public PolicyLoadException(string message)
        : this(string.Empty, null, message)
    {
    }

    public PolicyLoadException(string message, Exception innerException)
        : this(string.Empty, null, message, innerException)
    {
    }

    public PolicyLoadException(string filePath, int? line, string problem)
        : this(filePath, line, problem, null)
    {
    }

    public PolicyLoadException(string filePath, int? line, string problem, Exception? innerException)
        : base(FormatMessage(filePath, line, problem), innerException)
    {
        FilePath = filePath;
        Line = line;
        Problem = problem;
    }

    public string FilePath { get; }

    /// <summary>1-based, or null when no line applies.</summary>
    public int? Line { get; }

    public string Problem { get; }

    private static string FormatMessage(string filePath, int? line, string problem)
    {
        if (string.IsNullOrEmpty(filePath))
        {
            return problem;
        }

        return line is { } value
            ? string.Create(CultureInfo.InvariantCulture, $"{filePath}:{value}: {problem}")
            : $"{filePath}: {problem}";
    }
}
