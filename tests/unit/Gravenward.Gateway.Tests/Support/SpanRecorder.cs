using System.Collections.Concurrent;
using System.Diagnostics;
using Gravenward.Gateway.Telemetry;

namespace Gravenward.Gateway.Tests.Support;

[CollectionDefinition(nameof(ProcessWideTelemetry), DisableParallelization = true)]
public sealed class ProcessWideTelemetry
{
}

/// <summary>
/// Listens to the gateway's activity source and keeps every span that ends, as an exporter would see it. A listener is
/// process-wide and makes every test's requests traced, so the tests that use one run alone
/// (<see cref="ProcessWideTelemetry"/>).
/// </summary>
internal sealed class SpanRecorder : IDisposable
{
    private readonly ActivityListener _listener;
    private readonly ConcurrentQueue<Activity> _ended = new();

    /// <param name="sampled">False makes every span a non-recorded one, as a sampler that drops it would.</param>
    public SpanRecorder(bool sampled = true)
    {
        _listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == GatewayTelemetry.Name,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) =>
                sampled ? ActivitySamplingResult.AllDataAndRecorded : ActivitySamplingResult.PropagationData,
            ActivityStopped = _ended.Enqueue,
        };
        ActivitySource.AddActivityListener(_listener);
    }

    public IReadOnlyList<Activity> Ended => [.. _ended];

    /// <summary>The one server span that ended with the request ID <paramref name="requestId"/>.</summary>
    public Activity Server(string requestId) => Assert.Single(
        Ended,
        span => span.Kind == ActivityKind.Server
            && Equals(span.GetTagItem(GatewayTelemetry.RequestIdAttribute), requestId));

    public void Dispose()
    {
        _listener.Dispose();
        GC.SuppressFinalize(this);
    }
}
