using Gravenward.Audit.Writing;

namespace Gravenward.Audit.Tests.Support;

internal static class TestWriters
{
    public const string Version = "1.2.3-test";
    public const string Commit = "0123456789ab";
    public const string BuildDate = "2026-12-01T10:00:00Z";
    public const string PolicyHash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    // The lock retry is short so tests that wait for a lock run fast.
    public static AuditWriterOptions Options(
        string folder,
        TimeProvider? time = null,
        TextWriter? log = null,
        bool allowHttpIssuers = false,
        int queueCapacity = AuditWriter.QueueCapacity,
        Func<string, Stream>? openLog = null,
        int maxBatchEntries = AuditWriter.DefaultMaxBatchEntries,
        Func<string, FileStream>? openLock = null) => new()
        {
            Folder = folder,
            GatewayStart = new AuditGatewayStart(Version, Commit, BuildDate, PolicyHash, allowHttpIssuers),
            TimeProvider = time ?? new ManualTime(),
            Log = log ?? TextWriter.Null,
            QueueCapacity = queueCapacity,
            LockRetryInterval = TimeSpan.FromMilliseconds(20),
            OpenLog = openLog,
            MaxBatchEntries = maxBatchEntries,
            OpenLock = openLock,
        };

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
    public static async Task RunOnceAsync(string folder)
    {
        await using var writer = await StartAsync(Options(folder));
    }
}
