using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using Gravenward.Audit.Writing;
using Gravenward.Core.Policy;
using Gravenward.Gateway.Auditing;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tests.Support;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Yarp.ReverseProxy.Forwarder;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.Tests.Auditing;

// T13: the pipeline in front of a real audit writer. AUD-9: an allow waits for its decision entry and, while the writer
// refuses appends, gets 503 audit_unavailable and is not forwarded (deferred from T12). A deny keeps its answer whatever
// becomes of its entry, and a flood of denies cannot crowd out an allow (section 7.7). NFR-2: a fault while the entry is
// built is a 503, never a forward. Text with lone surrogates is written with U+FFFD (section 7.3). OPS-3: a request in
// flight at a stop has its completion entry written before gateway_stop, the last entry, and one still running when the
// stop's time is up is recorded as shutdown_aborted. An allow handed over with the caller already gone, or while a stop
// comes, never leaves a completion without its decision ahead of it; a fault while an allow is built leaves a deny for
// it; a caller that leaves before the decision is a client_aborted deny; an upstream error during the stop's abort keeps
// its reason; and a request the stop has recorded sends no response.
public sealed class PipelineAuditTests : IAsyncDisposable
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(15);

    private static readonly GatewayPolicy _policy = PolicyLoader.Parse(
        """
        version: 1
        routes:
          - id: api
            match:
              path_prefix: /api
            upstream: http://backend.invalid:8080
            protocol: http
            rules:
              - id: open
                effect: allow
                path: /api/**
                public: true
          - id: permits
            match:
              path_prefix: /PermitService.asmx
            upstream: http://permits.invalid:8080
            protocol: soap
            rules:
              - id: status
                effect: allow
                soap_operation: [GetPermit]
                public: true
        """,
        "test-policy.yaml");

    private readonly TempAuditFolder _audit = new();
    private readonly CountingForwarder _forwarder = new();
    private readonly StringWriter _logText = new(CultureInfo.InvariantCulture);
    private readonly TextWriter _operatingLog;
    private ControlledStream? _log;
    private AuditWriter? _writer;
    private ServiceProvider? _services;

    public PipelineAuditTests()
    {
        _operatingLog = TextWriter.Synchronized(_logText);
    }

    private AuditWriter Writer => _writer ?? throw new InvalidOperationException("Not started.");

    private ControlledStream Log => _log ?? throw new InvalidOperationException("Not started.");

    private InFlightRequests InFlight => _services?.GetRequiredService<InFlightRequests>() ?? throw new InvalidOperationException("Not started.");

    public async ValueTask DisposeAsync()
    {
        _forwarder.Release();
        if (_services is not null)
        {
            await _services.DisposeAsync();
        }

        if (_writer is not null)
        {
            await _writer.DisposeAsync();
        }

        await _operatingLog.DisposeAsync();
        await _logText.DisposeAsync();
        _audit.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task AllowIsNotForwardedWhileTheWriterIsFaulted()
    {
        var pipeline = await StartAsync();
        await FaultWriterAsync();
        var context = NewContext("GET", "/api/items");

        await pipeline.HandleAsync(context);

        AssertError(context, 503, "audit_unavailable");
        Assert.Equal(0, _forwarder.Calls);
    }

    // Section 7.5: a full queue counts as "cannot write".
    [Fact]
    public async Task AllowIsNotForwardedWhileTheQueueIsFull()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var pipeline = await StartAsync(queueCapacity: 1);
        Log.Hold();
        var held = Writer.AppendAsync(new JsonObject { ["type"] = "held" }, cancellationToken).AsTask();
        await Log.WriteWaiting.WaitAsync(_timeout, cancellationToken);
        var queued = Writer.AppendAsync(new JsonObject { ["type"] = "queued" }, cancellationToken).AsTask();
        var context = NewContext("GET", "/api/items");

        await pipeline.HandleAsync(context);

        AssertError(context, 503, "audit_unavailable");
        Assert.Equal(0, _forwarder.Calls);
        Log.Release();
        Assert.True((await held.WaitAsync(_timeout, cancellationToken)).IsWritten);
        Assert.True((await queued.WaitAsync(_timeout, cancellationToken)).IsWritten);
        Assert.Equal("chain_start,gateway_start,held,queued", Types(ReadChain(_audit.FirstLogPath)));
    }

    [Fact]
    public async Task DenyIsAnsweredWhenItsEntryIsNotWritten()
    {
        var pipeline = await StartAsync();
        await FaultWriterAsync();
        var first = NewContext("GET", "/nowhere");
        var second = NewContext("GET", "/nowhere/again");

        await pipeline.HandleAsync(first);
        await pipeline.HandleAsync(second);

        AssertError(first, 404, "no_route");
        AssertError(second, 404, "no_route");

        // Reported once for the run, with no entry contents.
        var log = _logText.ToString();
        Assert.Equal(
            "gravenward: audit: a decision entry was not written (Failed); more are counted until one is written (AUD-9)",
            Assert.Single(log.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)));
        Assert.DoesNotContain("/nowhere", log, StringComparison.Ordinal);
    }

    // Section 7.7: past 90% of the queue, denies are dropped and counted, the writer stays ready, and an allowed request
    // still has room for its decision entry. Once there is room again one denies_dropped entry gives the count.
    [Fact]
    public async Task DenyFloodPastNinetyPercentIsDroppedWhileAnAllowedRequestGetsThrough()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var pipeline = await StartAsync(queueCapacity: 10);
        Log.Hold();
        var held = Writer.AppendAsync(new JsonObject { ["type"] = "held" }, cancellationToken).AsTask();
        await Log.WriteWaiting.WaitAsync(_timeout, cancellationToken);
        var denied = Enumerable.Range(0, 15).Select(_ => NewContext("GET", "/nowhere")).ToList();

        foreach (var context in denied)
        {
            await pipeline.HandleAsync(context);
        }

        Assert.All(denied, context => AssertError(context, 404, "no_route"));
        Assert.Equal(6, Writer.DeniesDropped);
        Assert.True(Writer.State.IsReady, Writer.State.Reason);

        var allowed = NewContext("GET", "/api/items");
        var forwarding = pipeline.HandleAsync(allowed);
        Log.Release();
        await forwarding.WaitAsync(_timeout, cancellationToken);
        Assert.True((await held.WaitAsync(_timeout, cancellationToken)).IsWritten);

        Assert.Equal(200, allowed.Response.StatusCode);
        Assert.Equal(1, _forwarder.Calls);
        var entries = await WaitForEntriesAsync(2 + 1 + 9 + 2 + 1);
        var decisions = entries.Where(entry => Text(entry, "type") == "decision").ToList();
        Assert.Equal(Joined([.. Enumerable.Repeat("deny", 9), "allow"]), Joined(decisions.Select(entry => Text(entry, "decision"))));
        var requestId = Text(Assert.Single(decisions, entry => Text(entry, "decision") == "allow"), "request_id");
        Assert.Equal("decision,completion", Types(entries.Where(entry => entry.ContainsKey("request_id") && Text(entry, "request_id") == requestId)));
        var dropped = Assert.Single(entries, entry => Text(entry, "type") == "denies_dropped");
        Assert.Equal(6, Number(dropped, "count"));

        // AUD-1: denied requests equal the deny entries written plus the counts in denies_dropped entries.
        var denyEntries = decisions.Count(entry => Text(entry, "decision") == "deny");
        var droppedCount = entries.Where(entry => Text(entry, "type") == "denies_dropped").Sum(entry => Number(entry, "count"));
        Assert.Equal((long)denied.Count, denyEntries + droppedCount);

        // Noted once, with no entry contents.
        Assert.Equal(
            "gravenward: audit: deny entries are dropped while the audit queue is at least 90% full; the writer records how many in a denies_dropped entry (section 7.7)",
            Assert.Single(_logText.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)));
    }

    // NFR-2, fault injection while the decision entry is built.
    [Fact]
    public async Task FaultWhileTheEntryIsBuiltIsInternalErrorAndNothingIsForwarded()
    {
        var pipeline = await StartAsync(faultHook: _ => throw new InvalidOperationException("injected"));
        var allowed = NewContext("GET", "/api/items");
        var denied = NewContext("GET", "/nowhere");

        await pipeline.HandleAsync(allowed);
        await pipeline.HandleAsync(denied);

        AssertError(allowed, 503, "internal_error");
        AssertError(denied, 404, "no_route");
        Assert.Equal(0, _forwarder.Calls);
        Assert.Equal("chain_start,gateway_start", Types(ReadChain(_audit.FirstLogPath)));

        // The denies that could not be built either are reported once, by the exception's type only.
        Assert.Equal(
            "gravenward: audit: a decision entry was not written (InvalidOperationException); more are counted until one is written (AUD-9)",
            Assert.Single(_logText.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)));
    }

    // NFR-2: the allow could not be built, so the deny for the fault is the request's one decision entry.
    [Fact]
    public async Task FaultWhileAnAllowEntryIsBuiltLeavesADenyForTheFault()
    {
        var pipeline = await StartAsync(faultHook: decision =>
        {
            if (decision.IsAllowed)
            {
                throw new InvalidOperationException("injected");
            }
        });
        var context = NewContext("GET", "/api/items");

        await pipeline.HandleAsync(context);

        AssertError(context, 503, "internal_error");
        Assert.Equal(0, _forwarder.Calls);
        var entries = await WaitForEntriesAsync(3);
        Assert.Equal("chain_start,gateway_start,decision", Types(entries));
        Assert.Equal(context.Response.Headers["X-Request-Id"].ToString(), Text(entries[2], "request_id"));
        Assert.Equal("deny", Text(entries[2], "decision"));
        Assert.Equal("internal_error", Text(entries[2], "reason"));
        Assert.Equal("api", Text(entries[2], "route_id"));
        Assert.Equal(string.Empty, _logText.ToString());
    }

    // The caller is gone before its allow is handed over: the entry is still queued without the token, so a completion
    // never comes without its decision ahead of it.
    [Fact]
    public async Task AllowWithTheCallerAlreadyGoneNeverHasACompletionWithoutItsDecision()
    {
        var pipeline = await StartAsync();
        var context = NewContext("GET", "/api/items");
        context.RequestAborted = new CancellationToken(canceled: true);

        await pipeline.HandleAsync(context);

        var entries = await WaitForEntriesAsync(4);
        Assert.Equal("chain_start,gateway_start,decision,completion", Types(entries));
        var (decision, completion) = (entries[2], entries[3]);
        Assert.Equal("allow", Text(decision, "decision"));
        Assert.Equal(Text(decision, "request_id"), Text(completion, "request_id"));
    }

    // Section 7.7: a caller that leaves before the decision has its one decision entry, a deny with client_aborted.
    [Fact]
    public async Task CallerThatLeavesBeforeTheDecisionIsADenyWithClientAborted()
    {
        var pipeline = await StartAsync();
        var context = NewContext("POST", "/PermitService.asmx");
        context.Request.ContentType = "text/xml; charset=utf-8";
        context.RequestAborted = new CancellationToken(canceled: true);

        await pipeline.HandleAsync(context);

        Assert.Empty(((MemoryStream)context.Response.Body).ToArray());
        Assert.Equal(0, _forwarder.Calls);
        var entries = await WaitForEntriesAsync(3);
        Assert.Equal("chain_start,gateway_start,decision", Types(entries));
        Assert.Equal("deny", Text(entries[2], "decision"));
        Assert.Equal("client_aborted", Text(entries[2], "reason"));
        Assert.Equal("/PermitService.asmx", Text(entries[2], "path"));
    }

    [Fact]
    public async Task ForwardedRequestHasItsDecisionThenItsCompletion()
    {
        var pipeline = await StartAsync();
        _forwarder.UpstreamStatus = 201;
        var context = NewContext("GET", "/api/items");

        await pipeline.HandleAsync(context);

        Assert.Equal(201, context.Response.StatusCode);
        var entries = await WaitForEntriesAsync(4);
        Assert.Equal("chain_start,gateway_start,decision,completion", Types(entries));
        var (decision, completion) = (entries[2], entries[3]);

        // The X-Request-Id header is set when the response starts, which a DefaultHttpContext never does.
        var requestId = Text(decision, "request_id");
        Assert.NotEmpty(requestId);
        Assert.Equal(requestId, Text(decision, "request_id"));
        Assert.Equal("allow", Text(decision, "decision"));
        Assert.Equal(requestId, Text(completion, "request_id"));
        Assert.Equal("allowed", Text(completion, "reason"));
        Assert.Equal(201, Number(completion, "upstream_status"));
        Assert.True(Number(completion, "duration_ms") >= 0);
    }

    // Section 7.3: a lone surrogate cannot be written, so it is replaced rather than lose the entry.
    [Fact]
    public async Task LoneSurrogatesInThePathAreWrittenAsReplacementCharacters()
    {
        var pipeline = await StartAsync();
        var context = NewContext("GET", "/api/a\ud800b/\udc00/\ud83d\ude00");

        await pipeline.HandleAsync(context);

        var decision = (await WaitForEntriesAsync(3))[2];
        Assert.Equal("decision", Text(decision, "type"));
        Assert.Equal("/api/a\ufffdb/\ufffd/\ud83d\ude00", Text(decision, "path"));
    }

    // OPS-3: gateway_stop waits for the request in flight, and nothing follows it.
    [Fact]
    public async Task GatewayStopComesAfterTheCompletionOfARequestInFlight()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var pipeline = await StartAsync();
        _forwarder.Hold();
        var inFlight = pipeline.HandleAsync(NewContext("GET", "/api/slow"));
        await _forwarder.Waiting.WaitAsync(_timeout, cancellationToken);
        var startup = new AuditStartup(Writer, _services!.GetRequiredService<InFlightRequests>(), _operatingLog);

        var stopping = startup.StopAsync(cancellationToken);
        await Task.Delay(200, cancellationToken);
        Assert.False(stopping.IsCompleted);
        _forwarder.Release();
        await inFlight.WaitAsync(_timeout, cancellationToken);
        await stopping.WaitAsync(_timeout, cancellationToken);

        var entries = ReadFolderChain(_audit.Folder);
        Assert.Equal("chain_start,gateway_start,decision,completion,gateway_stop", Types(entries));
        Assert.Equal(
            "hash,instance_id,prev_hash,seq,ts,type,v",
            Joined(entries[^1].Select(member => member.Key).Order(StringComparer.Ordinal)));
        Assert.Equal(AuditAppendStatus.Stopped, (await Writer.AppendAsync(new JsonObject { ["type"] = "late" }, cancellationToken)).Status);
        Assert.Equal(string.Empty, _logText.ToString());
    }

    // OPS-3, section 7.7: a request still with the older system when the stop's time is up has its call cancelled, its
    // connection closed with no response, and its completion recorded as shutdown_aborted before gateway_stop.
    [Fact]
    public async Task RequestStillInFlightWhenTheStopsTimeIsUpIsRecordedAsShutdownAborted()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var pipeline = await StartAsync();
        _forwarder.Hold();
        var context = NewContext("GET", "/api/slow");
        var inFlight = pipeline.HandleAsync(context);
        await _forwarder.Waiting.WaitAsync(_timeout, cancellationToken);
        var startup = new AuditStartup(Writer, InFlight, _operatingLog) { DrainTimeout = TimeSpan.FromMilliseconds(200) };

        await startup.StoppingAsync(cancellationToken);
        await startup.StopAsync(cancellationToken).WaitAsync(_timeout, cancellationToken);
        await inFlight.WaitAsync(_timeout, cancellationToken);

        var entries = ReadFolderChain(_audit.Folder);
        Assert.Equal("chain_start,gateway_start,decision,completion,gateway_stop", Types(entries));
        var (decision, completion) = (entries[2], entries[3]);
        Assert.Equal(Text(decision, "request_id"), Text(completion, "request_id"));
        Assert.Equal("shutdown_aborted", Text(completion, "reason"));
        Assert.False(completion.ContainsKey("upstream_status"));
        Assert.True(_forwarder.SawCancellation);
        Assert.Empty(((MemoryStream)context.Response.Body).ToArray());
        Assert.Equal(
            "gravenward: audit: 1 requests had not ended 0.2 s after the stop began; they are aborted and recorded as shutdown_aborted (OPS-3)",
            Assert.Single(_logText.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)));
    }

    // A request that does not end when aborted has its shutdown_aborted completion handed over for it, and when it does
    // end later it hands over nothing: one completion per request.
    [Fact]
    public async Task RequestThatDoesNotEndWhenAbortedStillHasExactlyOneShutdownAbortedCompletion()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var pipeline = await StartAsync();
        _forwarder.Hold(ignoreCancellation: true);
        var inFlight = pipeline.HandleAsync(NewContext("GET", "/api/stuck"));
        await _forwarder.Waiting.WaitAsync(_timeout, cancellationToken);
        var startup = new AuditStartup(Writer, InFlight, _operatingLog)
        {
            DrainTimeout = TimeSpan.FromMilliseconds(200),
            AbortGrace = TimeSpan.FromMilliseconds(200),
        };

        await startup.StoppingAsync(cancellationToken);
        await startup.StopAsync(cancellationToken).WaitAsync(_timeout, cancellationToken);
        Assert.False(inFlight.IsCompleted);
        _forwarder.Release();
        await inFlight.WaitAsync(_timeout, cancellationToken);

        var entries = ReadFolderChain(_audit.Folder);
        Assert.Equal("chain_start,gateway_start,decision,completion,gateway_stop", Types(entries));
        Assert.Equal("shutdown_aborted", Text(entries[3], "reason"));
        Assert.Contains(
            "gravenward: audit: 1 aborted requests had not ended 0.2 s later; their shutdown_aborted entries are handed over for them",
            _logText.ToString(),
            StringComparison.Ordinal);
    }

    // OPS-3, the race of a stop with an allow being handed over: the stop leaves the request alone until its entry is
    // queued, so no shutdown_aborted completion is queued ahead of its decision; the request then goes on as usual.
    [Fact]
    public async Task StopWhileAnAllowIsHandedOverRecordsNothingAheadOfItsDecision()
    {
        var recordedByStop = -1;
        var pipeline = await StartAsync(faultHook: decision =>
        {
            if (decision.IsAllowed)
            {
                recordedByStop = InFlight.RecordRemainingAsShutdownAborted();
            }
        });
        var context = NewContext("GET", "/api/items");

        await pipeline.HandleAsync(context);

        Assert.Equal(0, recordedByStop);
        Assert.Equal(200, context.Response.StatusCode);
        Assert.Equal(1, _forwarder.Calls);
        var entries = await WaitForEntriesAsync(4);
        Assert.Equal("chain_start,gateway_start,decision,completion", Types(entries));
        Assert.Equal("allow", Text(entries[2], "decision"));
        Assert.Equal("allowed", Text(entries[3], "reason"));
    }

    // OPS-3: gateway_stop handed over while an allow is being handed over. The allow is refused, so the request gets 503
    // audit_unavailable, is not forwarded, and has neither entry; nothing follows gateway_stop.
    [Fact]
    public async Task GatewayStopHandedOverWhileAnAllowIsHandedOverRefusesItWithNoCompletion()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        Task<AuditAppendResult>? stop = null;
        var recordedByStop = -1;
        var pipeline = await StartAsync(faultHook: decision =>
        {
            if (decision.IsAllowed)
            {
                recordedByStop = InFlight.RecordRemainingAsShutdownAborted();
                stop = Writer.AppendLastAsync(AuditEntries.GatewayStop(), cancellationToken).AsTask();
            }
        });
        var context = NewContext("GET", "/api/items");

        await pipeline.HandleAsync(context);

        AssertError(context, 503, "audit_unavailable");
        Assert.Equal(0, _forwarder.Calls);
        Assert.Equal(0, recordedByStop);
        Assert.NotNull(stop);
        Assert.True((await stop.WaitAsync(_timeout, cancellationToken)).IsWritten);
        await Writer.DisposeAsync();
        Assert.Equal("chain_start,gateway_start,gateway_stop", Types(ReadFolderChain(_audit.Folder)));
    }

    // OPS-3: only what the stop's abort causes is shutdown_aborted. An upstream error that happens while the stop aborts
    // keeps its own reason and response.
    [Fact]
    public async Task UpstreamErrorWhileTheStopAbortsKeepsItsReason()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var pipeline = await StartAsync();
        _forwarder.Hold(ignoreCancellation: true);
        _forwarder.Error = ForwarderError.Request;
        var context = NewContext("GET", "/api/failing");
        var inFlight = pipeline.HandleAsync(context);
        await _forwarder.Waiting.WaitAsync(_timeout, cancellationToken);
        var startup = new AuditStartup(Writer, InFlight, _operatingLog)
        {
            DrainTimeout = TimeSpan.FromMilliseconds(200),
            AbortGrace = _timeout,
        };

        await startup.StoppingAsync(cancellationToken);
        var stopping = startup.StopAsync(cancellationToken);
        while (!InFlight.IsAborting)
        {
            await Task.Delay(20, cancellationToken);
        }

        _forwarder.Release();
        await inFlight.WaitAsync(_timeout, cancellationToken);
        await stopping.WaitAsync(_timeout, cancellationToken);

        AssertError(context, 502, "upstream_error");
        var entries = ReadFolderChain(_audit.Folder);
        Assert.Equal("chain_start,gateway_start,decision,completion,gateway_stop", Types(entries));
        Assert.Equal("upstream_error", Text(entries[3], "reason"));
    }

    // Section 7.4, OPS-3: a request the stop recorded as a shutdown_aborted deny while it was deciding sends no response
    // of its own when its decision comes, and has no second entry.
    [Fact]
    public async Task RequestTheStopRecordedWhileDecidingIsSentNoResponse()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var pipeline = await StartAsync();
        using var body = new HeldBody();
        var context = NewContext("POST", "/PermitService.asmx");
        context.Request.ContentType = "text/xml; charset=utf-8";
        context.Request.Body = body;
        var handling = pipeline.HandleAsync(context);
        await body.Reading.WaitAsync(_timeout, cancellationToken);

        Assert.Equal(1, InFlight.RecordRemainingAsShutdownAborted());
        body.Release();
        await handling.WaitAsync(_timeout, cancellationToken);

        Assert.Empty(((MemoryStream)context.Response.Body).ToArray());
        Assert.Equal(0, _forwarder.Calls);
        await Writer.DisposeAsync();
        var entries = ReadFolderChain(_audit.Folder);
        Assert.Equal("chain_start,gateway_start,decision", Types(entries));
        Assert.Equal("deny", Text(entries[2], "decision"));
        Assert.Equal("shutdown_aborted", Text(entries[2], "reason"));
    }

    // A writer that never became ready has nothing to stop, and has said why itself: no line about gateway_stop.
    [Fact]
    public async Task GatewayStopIsNotReportedWhenTheWriterNeverBecameReady()
    {
        await using var writer = new AuditWriter(new AuditWriterOptions
        {
            Folder = _audit.Folder,
            GatewayStart = new AuditGatewayStart("1.2.3-test", "0123456789ab", "2026-12-01T10:00:00Z", _policy.Sha256, allowHttpIssuers: false),
        });
        using var inFlight = new InFlightRequests();
        var startup = new AuditStartup(writer, inFlight, _operatingLog);

        await startup.StopAsync(TestContext.Current.CancellationToken);

        Assert.Equal(AuditWriterStatus.Stopped, writer.State.Status);
        Assert.Equal(string.Empty, _logText.ToString());
    }

    private async Task<GatewayPipeline> StartAsync(int queueCapacity = AuditWriter.QueueCapacity, Action<DecisionRecord>? faultHook = null)
    {
        var writer = new AuditWriter(new AuditWriterOptions
        {
            Folder = _audit.Folder,
            GatewayStart = new AuditGatewayStart("1.2.3-test", "0123456789ab", "2026-12-01T10:00:00Z", _policy.Sha256, allowHttpIssuers: false),
            OpenLog = path => _log = new ControlledStream(path),
            QueueCapacity = queueCapacity,
            RetryInterval = TimeSpan.FromMinutes(1),
        });
        _writer = writer;
        writer.Start();
        var state = await writer.Started.WaitAsync(_timeout, TestContext.Current.CancellationToken);
        Assert.True(state.IsReady, $"the writer is {state.Status}: {state.Reason}");

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddSingleton<IHostApplicationLifetime>(new FakeLifetime());
        services.AddSingleton(writer);
        services.AddSingleton<IDecisionRecorder>(new AuditRecorder(writer, _policy, _operatingLog) { FaultHook = faultHook });
        services.AddSingleton<IHttpForwarder>(_forwarder);
        var settings = new GatewaySettings(
            GatewaySettings.DefaultClockSkewSeconds,
            allowHttpIssuers: false,
            new IPEndPoint(IPAddress.Loopback, GatewaySettings.DefaultListenPort),
            new IPEndPoint(IPAddress.Loopback, GatewaySettings.DefaultHealthListenPort),
            [],
            _audit.Folder);
        GatewayHost.AddGatewayServices(services, _policy, settings);
        _services = services.BuildServiceProvider();
        return _services.GetRequiredService<GatewayPipeline>();
    }

    // A write fails, as on a full disk; the retry is a minute away, so the writer stays faulted for the test.
    private async Task FaultWriterAsync()
    {
        Log.Fault = new IOException("No space left on device");
        var lost = await Writer.AppendAsync(new JsonObject { ["type"] = "lost" }, TestContext.Current.CancellationToken);
        Assert.Equal(AuditAppendStatus.Failed, lost.Status);
        Assert.Equal(AuditWriterStatus.Faulted, Writer.State.Status);
    }

    // Entries handed over without waiting are written soon after the response.
    private async Task<IReadOnlyList<JsonObject>> WaitForEntriesAsync(int count)
    {
        var deadline = DateTime.UtcNow + _timeout;
        while (true)
        {
            var entries = ReadFolderChain(_audit.Folder, out _);
            if (entries.Count >= count)
            {
                return entries;
            }

            Assert.True(DateTime.UtcNow < deadline, $"only {entries.Count} entries were written: {Types(entries)}");
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }
    }

    private static DefaultHttpContext NewContext(string method, string path)
    {
        var context = new DefaultHttpContext();
        context.Request.Method = method;
        context.Request.Scheme = "http";
        context.Request.Path = path;
        context.Request.Headers.Host = "gateway.example.test";
        context.Features.Get<IHttpRequestFeature>()!.RawTarget = "/api/x";
        context.Connection.RemoteIpAddress = IPAddress.Loopback;
        context.Response.Body = new MemoryStream();
        return context;
    }

    private static void AssertError(DefaultHttpContext context, int status, string reason)
    {
        var requestId = context.Response.Headers["X-Request-Id"].ToString();
        var body = Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray());
        Assert.Equal(status, context.Response.StatusCode);
        Assert.Equal($$"""{"error":"{{reason}}","request_id":"{{requestId}}"}""", body);
    }

    // Counts calls, answers with UpstreamStatus as the older system would, and can hold a call until released. A held
    // call ends as the forwarder's would when its token is cancelled, unless told to ignore it.
    private sealed class CountingForwarder : IHttpForwarder
    {
        private readonly TaskCompletionSource _waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource? _gate;
        private bool _ignoreCancellation;
        private int _calls;
        private volatile bool _sawCancellation;

        public int Calls => Volatile.Read(ref _calls);

        public int UpstreamStatus { get; set; } = 200;

        /// <summary>What a call ends with; anything but None ends it with no response from the older system.</summary>
        public ForwarderError Error { get; set; } = ForwarderError.None;

        public Task Waiting => _waiting.Task;

        public bool SawCancellation => _sawCancellation;

        public void Hold(bool ignoreCancellation = false)
        {
            _ignoreCancellation = ignoreCancellation;
            _gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        public void Release() => _gate?.TrySetResult();

        public ValueTask<ForwarderError> SendAsync(
            HttpContext context,
            string destinationPrefix,
            HttpMessageInvoker httpClient,
            ForwarderRequestConfig requestConfig,
            HttpTransformer transformer) =>
            SendAsync(context, destinationPrefix, httpClient, requestConfig, transformer, CancellationToken.None);

        public async ValueTask<ForwarderError> SendAsync(
            HttpContext context,
            string destinationPrefix,
            HttpMessageInvoker httpClient,
            ForwarderRequestConfig requestConfig,
            HttpTransformer transformer,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            _waiting.TrySetResult();
            if (_gate is { } gate)
            {
                try
                {
                    await gate.Task.WaitAsync(_ignoreCancellation ? CancellationToken.None : cancellationToken);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    _sawCancellation = true;
                    return ForwarderError.RequestCanceled;
                }
            }

            if (Error != ForwarderError.None)
            {
                return Error;
            }

            context.Features.Get<GatewayRequest>()?.RecordUpstreamStatus(UpstreamStatus);
            context.Response.StatusCode = UpstreamStatus;
            return ForwarderError.None;
        }
    }

    // A request body that sends nothing until released, then ends: the request is still deciding meanwhile.
    private sealed class HeldBody : Stream
    {
        private readonly TaskCompletionSource _reading = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task Reading => _reading.Task;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public void Release() => _released.TrySetResult();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _reading.TrySetResult();
            await _released.Task.WaitAsync(cancellationToken);
            return 0;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
