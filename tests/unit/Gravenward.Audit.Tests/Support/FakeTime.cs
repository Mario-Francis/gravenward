namespace Gravenward.Audit.Tests.Support;

/// <summary>
/// A clock and timers that move only when the test calls <see cref="Advance"/>. Timers that fall due run on the thread
/// pool, so the test waits for what they cause. Timestamps count from 0 in ticks of 100 ns.
/// </summary>
internal sealed class FakeTime : TimeProvider
{
    private readonly Lock _gate = new();
    private readonly List<FakeTimer> _timers = [];
    private DateTimeOffset _now = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
    private long _elapsedTicks;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override long GetTimestamp()
    {
        lock (_gate)
        {
            return _elapsedTicks;
        }
    }

    public override DateTimeOffset GetUtcNow()
    {
        lock (_gate)
        {
            return _now;
        }
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        ArgumentNullException.ThrowIfNull(callback);
        var timer = new FakeTimer(this, callback, state);
        timer.Change(dueTime, period);
        return timer;
    }

    /// <summary>
    /// Whether a timer will fall due at <paramref name="at"/> from the start, so that a test can wait until the code it
    /// drives is waiting before it moves the clock.
    /// </summary>
    public bool HasTimerDueAt(TimeSpan at)
    {
        lock (_gate)
        {
            return _timers.Exists(timer => timer.DueTicks == at.Ticks);
        }
    }

    /// <summary>How many timers are waiting to fall due.</summary>
    public int PendingTimerCount
    {
        get
        {
            lock (_gate)
            {
                return _timers.Count(timer => timer.IsArmed);
            }
        }
    }

    /// <summary>The time from the start, as <see cref="HasTimerDueAt"/> counts it.</summary>
    public TimeSpan Elapsed => TimeSpan.FromTicks(GetTimestamp());

    /// <summary>Moves the clock on and runs every timer that falls due by then, once.</summary>
    public void Advance(TimeSpan by)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(by, TimeSpan.Zero);
        List<FakeTimer> due = [];
        lock (_gate)
        {
            _elapsedTicks += by.Ticks;
            _now += by;
            foreach (var timer in _timers)
            {
                if (timer.TakeIfDue(_elapsedTicks))
                {
                    due.Add(timer);
                }
            }
        }

        foreach (var timer in due)
        {
            ThreadPool.QueueUserWorkItem(_ => timer.Run());
        }
    }

    private void Schedule(FakeTimer timer, TimeSpan dueTime, TimeSpan period)
    {
        var runNow = false;
        lock (_gate)
        {
            _timers.Remove(timer);
            if (dueTime == Timeout.InfiniteTimeSpan)
            {
                return;
            }

            timer.Arm(_elapsedTicks + dueTime.Ticks, period == Timeout.InfiniteTimeSpan ? 0 : period.Ticks);
            if (dueTime <= TimeSpan.Zero)
            {
                runNow = timer.TakeIfDue(_elapsedTicks);
            }

            if (timer.IsArmed)
            {
                _timers.Add(timer);
            }
        }

        if (runNow)
        {
            ThreadPool.QueueUserWorkItem(_ => timer.Run());
        }
    }

    private void Remove(FakeTimer timer)
    {
        lock (_gate)
        {
            _timers.Remove(timer);
        }
    }

    // Its fields are guarded by the owner's lock.
    private sealed class FakeTimer(FakeTime owner, TimerCallback callback, object? state) : ITimer
    {
        private long _dueTicks = -1;
        private long _periodTicks;
        private volatile bool _disposed;

        public bool IsArmed => _dueTicks >= 0;

        public long DueTicks => _dueTicks;

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            if (_disposed)
            {
                return false;
            }

            owner.Schedule(this, dueTime, period);
            return true;
        }

        public void Arm(long dueTicks, long periodTicks)
        {
            _dueTicks = dueTicks;
            _periodTicks = periodTicks;
        }

        // Due by now: armed again for its period, or disarmed.
        public bool TakeIfDue(long nowTicks)
        {
            if (_dueTicks < 0 || _dueTicks > nowTicks)
            {
                return false;
            }

            _dueTicks = _periodTicks > 0 ? nowTicks + _periodTicks : -1;
            return true;
        }

        public void Run()
        {
            if (!_disposed)
            {
                callback(state);
            }
        }

        public void Dispose()
        {
            _disposed = true;
            owner.Remove(this);
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
