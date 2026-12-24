using Gravenward.Audit.Writing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Gravenward.Audit.Tests.Support;

internal static class TestWriters
{
    public const string Version = "1.2.3-test";
    public const string Commit = "0123456789ab";
    public const string BuildDate = "2026-12-01T10:00:00Z";
    public const string PolicyHash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    // The lock retry and the owner record's poll are short so tests that wait for a lock or a record run fast. The
    // retry after a fault, the write check and the stop timeout keep the writer's own values unless a test sets them.
    // The owner record's heartbeat comes with the write check unless a test sets it, so that the writer's timers fall
    // due together as before; its stale time is an hour unless a test sets it, so that a slow test machine never
    // fails a writer for a late heartbeat, and only the tests of the owner record wait for one to go stale.
    public static AuditWriterOptions Options(
        string folder,
        TimeProvider? time = null,
        ILogger? log = null,
        bool allowHttpIssuers = false,
        int queueCapacity = AuditWriter.QueueCapacity,
        Func<string, Stream>? openLog = null,
        int maxBatchEntries = AuditWriter.DefaultMaxBatchEntries,
        Func<string, FileStream>? openLock = null,
        long? rotateBytes = null,
        TimeSpan? retryInterval = null,
        TimeSpan? writeCheckInterval = null,
        TimeSpan? stopTimeout = null,
        Action<string>? checkWritable = null,
        Func<string, string?>? syncFolder = null,
        IAuditWriterMetrics? metrics = null,
        TimeSpan? ownerHeartbeatInterval = null,
        TimeSpan? ownerStaleAfter = null,
        TimeSpan? ownerPollInterval = null,
        Guid? bootId = null)
    {
        var heartbeat = ownerHeartbeatInterval ?? writeCheckInterval ?? AuditWriter.DefaultWriteCheckInterval;
        var stale = TimeSpan.FromHours(1) > heartbeat * 4 ? TimeSpan.FromHours(1) : heartbeat * 4;
        return new()
        {
            Folder = folder,
            GatewayStart = new AuditGatewayStart(Version, Commit, BuildDate, PolicyHash, allowHttpIssuers),
            TimeProvider = time ?? new ManualTime(),
            Logger = log ?? NullLogger.Instance,
            QueueCapacity = queueCapacity,
            LockRetryInterval = TimeSpan.FromMilliseconds(20),
            OpenLog = openLog,
            MaxBatchEntries = maxBatchEntries,
            OpenLock = openLock,
            RotateBytes = rotateBytes,
            RetryInterval = retryInterval ?? AuditWriter.DefaultRetryInterval,
            WriteCheckInterval = writeCheckInterval ?? AuditWriter.DefaultWriteCheckInterval,
            StopTimeout = stopTimeout ?? AuditWriter.DefaultStopTimeout,
            CheckWritable = checkWritable,
            SyncFolder = syncFolder,
            Metrics = metrics,
            OwnerHeartbeatInterval = heartbeat,
            OwnerStaleAfter = ownerStaleAfter ?? stale,
            OwnerPollInterval = ownerPollInterval ?? TimeSpan.FromMilliseconds(20),
            BootId = bootId,
        };
    }

    /// <summary>
    /// Starts a writer and waits until its start has ended with <paramref name="expected"/>. A writer that does not is
    /// disposed, so it releases the lock and the folder.
    /// </summary>
    public static async Task<AuditWriter> StartAsync(AuditWriterOptions options, AuditWriterStatus expected = AuditWriterStatus.Ready)
    {
        var writer = new AuditWriter(options);
        try
        {
            writer.Start();
            var state = await writer.Started.WaitAsync(Timeout, TestContext.Current.CancellationToken);
            Assert.True(state.Status == expected, $"expected {expected}, got {state.Status}: {state.Reason}");
            return writer;
        }
        catch
        {
            await writer.DisposeAsync();
            throw;
        }
    }

    /// <summary>Starts a writer on <paramref name="folder"/>, waits until it is ready, and disposes it.</summary>
    public static async Task RunOnceAsync(string folder, long? rotateBytes = null)
    {
        await using var writer = await StartAsync(Options(folder, rotateBytes: rotateBytes));
    }

    /// <summary>Waits in real time until <paramref name="condition"/> holds, or fails after <see cref="Timeout"/>.</summary>
    public static async Task WaitForAsync(Func<bool> condition, Func<string> describe)
    {
        var deadline = DateTime.UtcNow + Timeout;
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, $"timed out: {describe()}");
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }
    }
}
