namespace Gravenward.Audit.Tests.Support;

/// <summary>A clock the test sets. Timers are the system's, so a lock retry still waits in real time.</summary>
internal sealed class ManualTime : TimeProvider
{
    private readonly Lock _gate = new();
    private DateTimeOffset _now = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
    private int _reads;

    public DateTimeOffset Now
    {
        get
        {
            lock (_gate)
            {
                return _now;
            }
        }

        set
        {
            lock (_gate)
            {
                _now = value;
            }
        }
    }

    public int Reads
    {
        get
        {
            lock (_gate)
            {
                return _reads;
            }
        }
    }

    public override DateTimeOffset GetUtcNow()
    {
        lock (_gate)
        {
            _reads++;
            return _now;
        }
    }
}
