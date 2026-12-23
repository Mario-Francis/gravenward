using System.Globalization;
using System.Text.Json;
using Gravenward.Cli;
using Gravenward.Gateway.Auditing;
using Gravenward.Gateway.Pipeline;
using Gravenward.Gateway.Tests.Support;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Gateway.Tests.Anchoring;

// T15 with T14: the anchors the gateway exports, in the anchor file shape of section 7.8, match the chain it wrote
// (`gravenward verify --anchors`), and once the last 100 entries after an anchor are deleted, that anchor is reported
// missing from the chain (VER-3).
public sealed class AnchorVerifyTests
{
    [Fact]
    public async Task ExportedAnchorsVerifyAndTruncationAfterAnAnchorIsReported()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        await using var harness = AnchorHarness.Create();
        using var exportFolder = new TempAuditFolder();
        using var inFlight = new InFlightRequests();
        var startup = new AuditStartup(harness.Writer, inFlight, harness.Log, harness.Anchors);
        await startup.StartAsync(cancellationToken);
        await harness.WaitUntilReadyAsync();
        await harness.Anchors.TickAsync(cancellationToken);
        var last = await harness.AppendAsync(150);
        await harness.WaitUntilSyncedAsync(last);
        harness.AnchorTime.Advance(AnchorHarness.Interval);
        await harness.Anchors.TickAsync(cancellationToken);
        await startup.StoppingAsync(cancellationToken);
        await startup.StopAsync(cancellationToken);

        // Startup (gateway_start), the interval (the last decision) and the stop (gateway_stop).
        var records = harness.Exporter.Records;
        Assert.Equal(3, records.Count);
        Assert.Equal(last, records[1].Seq);
        var anchors = Path.Combine(exportFolder.Folder, "anchors.jsonl");
        await File.WriteAllLinesAsync(anchors, records.Select(record => record.ToAnchorLine()), cancellationToken);

        var verified = Verify(harness.Audit.Folder, anchors);

        Assert.Equal(0, verified.ExitCode);
        Assert.Equal("ok", verified.Root.GetProperty("result").GetString());
        Assert.Equal(3, Anchors(verified, "matched"));

        // VER-3: the last 100 entries go, the interval's anchor_emitted and gateway_stop among them.
        var log = LogFiles(harness.Audit.Folder)[^1];
        var lines = await File.ReadAllLinesAsync(log, cancellationToken);
        var kept = string.Concat(lines.Take(lines.Length - 100).Select(line => line + "\n"));
        await File.WriteAllTextAsync(log, kept, cancellationToken);

        var truncated = Verify(harness.Audit.Folder, anchors);

        Assert.Equal(1, truncated.ExitCode);
        Assert.Equal("problem", truncated.Root.GetProperty("result").GetString());
        Assert.Equal(1, Anchors(truncated, "matched"));
        Assert.Equal(2, Anchors(truncated, "missing_from_chain"));
    }

    private static int Anchors(VerifyOutput output, string category) =>
        output.Root.GetProperty("anchors").GetProperty(category).GetInt32();

    private static VerifyOutput Verify(string folder, string anchors)
    {
        using var stdout = new StringWriter(CultureInfo.InvariantCulture);
        using var stderr = new StringWriter(CultureInfo.InvariantCulture);
        var exitCode = CliApp.Run(["verify", folder, "--anchors", anchors, "--json"], stdout, stderr);
        Assert.Equal(string.Empty, stderr.ToString());
        using var document = JsonDocument.Parse(stdout.ToString());
        return new VerifyOutput(exitCode, document.RootElement.Clone());
    }

    private sealed record VerifyOutput(int ExitCode, JsonElement Root);
}
