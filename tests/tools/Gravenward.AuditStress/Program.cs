using System.Globalization;
using System.Text.Json.Nodes;
using Gravenward.Audit.Writing;

// Usage: Gravenward.AuditStress <audit-folder> [rotate-mb]
// Starts a writer on the folder through the public API, prints "ready", then appends entries from several tasks until
// the process is killed, printing "synced <seq>" whenever the newest entry forced to disk (AUD-10) moves on.
const int appenders = 8;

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

await using var writer = new AuditWriter(new AuditWriterOptions
{
    Folder = args[0],
    GatewayStart = new AuditGatewayStart("stress", "stress", "stress", new string('0', 64), allowHttpIssuers: false),
    RotateMegabytes = rotateMegabytes,
    Log = Console.Error,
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
    for (var n = 0L; ; n++)
    {
        var entry = new JsonObject { ["type"] = "stress", ["worker"] = worker, ["n"] = n, ["text"] = filler };
        var result = await writer.AppendAsync(entry, CancellationToken.None);
        if (result.Status == AuditAppendStatus.QueueFull)
        {
            await Task.Delay(1);
        }
        else if (!result.IsWritten)
        {
            throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture, $"append {result.Status}: {writer.State.Reason}"));
        }
    }
})).ToArray();

var reported = -1L;
while (true)
{
    if (tasks.FirstOrDefault(task => task.IsFaulted) is { } failed)
    {
        Console.Error.WriteLine(failed.Exception!.InnerException!.Message);
        return 1;
    }

    if (writer.LastSynced is { } synced && synced.Seq != reported)
    {
        reported = synced.Seq;
        Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"synced {synced.Seq}"));
    }

    await Task.Delay(20);
}
