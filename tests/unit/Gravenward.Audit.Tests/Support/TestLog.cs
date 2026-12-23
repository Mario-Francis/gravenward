using System.Text;

namespace Gravenward.Audit.Tests.Support;

/// <summary>The writer's operating log, one entry per line, safe to read while the writer runs.</summary>
internal sealed class TestLog : TextWriter
{
    private readonly List<string> _lines = [];

    public override Encoding Encoding => Encoding.UTF8;

    public IReadOnlyList<string> Lines
    {
        get
        {
            lock (_lines)
            {
                return [.. _lines];
            }
        }
    }

    public override void WriteLine(string? value)
    {
        lock (_lines)
        {
            _lines.Add(value ?? string.Empty);
        }
    }

    public override void Write(char value) => throw new NotSupportedException("The writer writes whole lines.");
}
