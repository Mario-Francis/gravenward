namespace Gravenward.Gateway.Tests.Support;

internal sealed class FakeTime : TimeProvider
{
    public DateTimeOffset Now { get; set; } = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);

    /// <summary>When set, reading the clock throws it (NFR-2 fault injection).</summary>
    public Exception? Fault { get; set; }

    public override DateTimeOffset GetUtcNow() => Fault is { } fault ? throw fault : Now;
}
