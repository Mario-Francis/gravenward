using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;
using Gravenward.AuditStress;

// Usage: Gravenward.AuditStress <audit-folder> [rotate-mb]
// Starts a writer on the folder through the public API, prints "ready", then appends entries from several tasks until
// the process is killed, printing "synced <seq>" whenever the newest entry forced to disk (AUD-10) moves on. So that a
// run whose test has gone never goes on writing, it also stops the writer and exits when its standard input reaches end
// of file (the test closed it, or died), and after 120 s at most. Standard input that is not redirected is the terminal
// (or /dev/null, which ends at once).
const int appenders = 8;
var maxRunTime = TimeSpan.FromSeconds(120);

if (args.Length is < 1 or > 2)
{
    Console.Error.WriteLine("usage: Gravenward.AuditStress <audit-folder> [rotate-mb]");
    return 2;
}

var rotateMegabytes = AuditWriter.DefaultRotateMegabytes;
if (args.Length == 2 && !int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out rotateMegabytes))
{
    Console.Error.WriteLine("rotate-mb must be a whole number");
    return 2;
}

var running = Stopwatch.StartNew();
var inputClosed = Task.Run(async () =>
{
    await using var input = Console.OpenStandardInput();
    var buffer = new byte[256];
    while (await input.ReadAsync(buffer) > 0)
    {
    }
});

using var stop = new CancellationTokenSource();
await using var writer = new AuditWriter(new AuditWriterOptions
{
    Folder = args[0],
    GatewayStart = new AuditGatewayStart("stress", "stress", "stress", new string('0', 64), allowHttpIssuers: false),
    RotateMegabytes = rotateMegabytes,
    Logger = new StandardErrorLogger(),
});
writer.Start();
var started = await writer.Started;
if (!started.IsReady)
{
    Console.Error.WriteLine(string.Create(CultureInfo.InvariantCulture, $"not ready: {started.Status} {started.Reason}"));
    return 1;
}

Console.WriteLine("ready");
var filler = new string('x', 200);
var tasks = Enumerable.Range(0, appenders).Select(worker => Task.Run(async () =>
{
    for (var n = 0L; !stop.IsCancellationRequested; n++)
    {
        var entry = new JsonObject { ["type"] = "stress", ["worker"] = worker, ["n"] = n, ["text"] = filler };
        var result = await writer.AppendAsync(entry, CancellationToken.None);
        if (result.Status == AuditAppendStatus.QueueFull)
        {
            await Task.Delay(1);
        }
        else if (!result.IsWritten && !stop.IsCancellationRequested)
        {
            throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture, $"append {result.Status}: {writer.State.Reason}"));
        }
    }
})).ToArray();

var reported = -1L;
var exitCode = 0;
while (true)
{
    if (tasks.FirstOrDefault(task => task.IsFaulted) is { } failed)
    {
        Console.Error.WriteLine(failed.Exception!.InnerException!.Message);
        exitCode = 1;
        break;
    }

    if (inputClosed.IsCompleted)
    {
        Console.Error.WriteLine("standard input closed: stopping");
        break;
    }

    if (running.Elapsed >= maxRunTime)
    {
        Console.Error.WriteLine(string.Create(CultureInfo.InvariantCulture, $"stopping after {maxRunTime.TotalSeconds} s"));
        exitCode = 3;
        break;
    }

    if (writer.LastSynced is { } synced && synced.Seq != reported)
    {
        reported = synced.Seq;
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"synced {synced.Seq}"));
    }

    await Task.Delay(20);
}

// The appenders see the stop, and the writer writes what is queued, forces it to disk and releases the folder.
await stop.CancelAsync();
await writer.DisposeAsync();
return exitCode;
