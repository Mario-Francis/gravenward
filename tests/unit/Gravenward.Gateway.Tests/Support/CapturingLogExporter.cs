using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using OpenTelemetry.Logs;
using OpenTelemetry.Resources;

namespace Gravenward.Gateway.Tests.Support;

/// <summary>
/// Keeps a copy of each exported log record, as the SDK reuses its LogRecord objects once a batch is exported, with the
/// resource of the provider that holds the exporter. <see cref="Fail"/> makes every export fail, and <see cref="Hold"/>
/// keeps exports waiting, before they read their batch, until <see cref="Release"/>, as a collector that never answers
/// would. <see cref="ExportsEnded"/> counts the exports that have returned.
/// </summary>
internal sealed class CapturingLogExporter : BaseExporter<LogRecord>
{
    private readonly Lock _gate = new();
    private readonly List<CapturedRecord> _records = [];
    private volatile bool _fail;
    private TaskCompletionSource _open = Opened();
    private int _exportsEnded;

    public bool Fail
    {
        get => _fail;
        set => _fail = value;
    }

    public int ExportsEnded => Volatile.Read(ref _exportsEnded);

    public IReadOnlyList<CapturedRecord> Records
    {
        get
        {
            lock (_gate)
            {
                return [.. _records];
            }
        }
    }

    public void Hold()
    {
        lock (_gate)
        {
            if (_open.Task.IsCompleted)
            {
                _open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }
        }
    }

    public void Release()
    {
        lock (_gate)
        {
            _open.TrySetResult();
        }
    }

    public override ExportResult Export(in Batch<LogRecord> batch)
    {
        try
        {
            Task open;
            lock (_gate)
            {
                open = _open.Task;
            }

            // Holds the batch processor's thread, as an export to a collector that never answers does.
            open.Wait();
            return Capture(batch);
        }
        finally
        {
            Interlocked.Increment(ref _exportsEnded);
        }
    }

    private static TaskCompletionSource Opened()
    {
        var open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        open.SetResult();
        return open;
    }

    private ExportResult Capture(in Batch<LogRecord> batch)
    {
        var resource = (ParentProvider?.GetResource() ?? Resource.Empty).Attributes.ToDictionary(
            attribute => attribute.Key, attribute => attribute.Value, StringComparer.Ordinal);
        lock (_gate)
        {
            foreach (var record in batch)
            {
                var attributes = (record.Attributes ?? []).ToDictionary(
                    attribute => attribute.Key, attribute => attribute.Value, StringComparer.Ordinal);
                _records.Add(new CapturedRecord(
                    record.CategoryName, record.EventId, record.LogLevel, record.Body, attributes, resource));
            }
        }

        return Fail ? ExportResult.Failure : ExportResult.Success;
    }
}

internal sealed record CapturedRecord(
    string? Category,
    EventId EventId,
    LogLevel Level,
    string? Body,
    IReadOnlyDictionary<string, object?> Attributes,
    IReadOnlyDictionary<string, object> Resource)
{
    public long Seq => (long)Attributes["seq"]!;

    public string Hash => (string)Attributes["hash"]!;

    /// <summary>
    /// The anchor as a line of the anchor file of section 7.8, as an export of the monitoring system gives it.
    /// </summary>
    public string ToAnchorLine() => new JsonObject
    {
        ["instance_id"] = (string)Attributes["instance_id"]!,
        ["seq"] = Seq,
        ["hash"] = Hash,
        ["ts"] = (string)Attributes["ts"]!,
        ["gateway_version"] = (string)Attributes["gateway_version"]!,
    }.ToJsonString();
}
