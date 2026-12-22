using System.Globalization;

namespace Gravenward.Core.Policy;

/// <summary>
/// A policy file failed a load-time check (POL-9). The message names the file, the line where known,
/// and the problem. It never contains file content beyond the offending key name, ID or value.
/// </summary>
public sealed class PolicyLoadException : Exception
{
    /// <summary>Creates an exception with a generic problem and no file.</summary>
    public PolicyLoadException()
        : this(string.Empty, null, "the policy file could not be loaded")
    {
    }

    /// <summary>Creates an exception with the given problem and no file.</summary>
    public PolicyLoadException(string message)
        : this(string.Empty, null, message)
    {
    }

    /// <summary>Creates an exception with the given problem, no file, and an inner exception.</summary>
    public PolicyLoadException(string message, Exception innerException)
        : this(string.Empty, null, message, innerException)
    {
    }

    /// <summary>Creates an exception for a problem in a file.</summary>
    public PolicyLoadException(string filePath, int? line, string problem)
        : this(filePath, line, problem, null)
    {
    }

    /// <summary>Creates an exception for a problem in a file, with an inner exception.</summary>
    public PolicyLoadException(string filePath, int? line, string problem, Exception? innerException)
        : base(FormatMessage(filePath, line, problem), innerException)
    {
        FilePath = filePath;
        Line = line;
        Problem = problem;
    }

    /// <summary>The policy file's path, as given to the loader.</summary>
    public string FilePath { get; }

    /// <summary>The 1-based line of the offending key or value, or null when no line applies.</summary>
    public int? Line { get; }

    /// <summary>A short, plain description of the problem.</summary>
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
