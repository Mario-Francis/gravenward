using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using Gravenward.Audit.Tests.Support;
using static Gravenward.Audit.Tests.Support.AuditChain;

namespace Gravenward.Audit.Tests.Writing;

// T12: AUD-10, AUD-12, ANC-6. A writer in a process of its own (tests/tools/Gravenward.AuditStress) appends entries from
// several tasks, rotating at 1 MiB, and is killed (SIGKILL on Unix), so it has no chance to stop. Every complete line
// still verifies, the chain reaches at least the last entry the process reported as forced to disk, and a new writer on
// the folder moves any partly written line aside and continues the chain. The tool's standard input is a pipe from this
// test, so the tool also stops if the test dies before it kills it.
public sealed class AuditCrashTests : IDisposable
{
    private const string _stressDllKey = "GravenwardAuditStressDll";
    private const string _syncedPrefix = "synced ";

    // About three log files of 1 MiB.
    private const long _syncedBeforeKill = 5_000;

    private static readonly TimeSpan _runTimeout = TimeSpan.FromSeconds(60);

    private readonly TestAuditFolder _folder = new();
    private readonly StringBuilder _output = new();
    private long _lastSynced = -1;

    public void Dispose()
    {
        _folder.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task KilledWriterLosesNothingUpToTheLastSyncedEntry()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        using (var process = StartStress())
        {
            try
            {
                var deadline = DateTime.UtcNow + _runTimeout;
                while (Interlocked.Read(ref _lastSynced) < _syncedBeforeKill)
                {
                    Assert.False(process.HasExited, $"the stress process exited:\n{Output()}");
                    Assert.True(DateTime.UtcNow < deadline, $"fewer than {_syncedBeforeKill} entries synced:\n{Output()}");
                    await Task.Delay(20, cancellationToken);
                }
            }
            finally
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                    // It has already exited.
                }

                await process.WaitForExitAsync(cancellationToken);
            }
        }

        // The page cache survives a SIGKILL, so lines written after the last sync are still in the files here: this test
        // shows that LastSynced never names an entry that was not written, that every complete line verifies and that a
        // restart recovers. That the writer forces the files to disk is shown by the SyncCount tests (AuditSyncTests,
        // AuditRotationTests), since only a power loss would lose the lines that were not.
        //
        // Every line up to the last complete one verifies, across the rotated files, and covers what was reported synced.
        var reported = Interlocked.Read(ref _lastSynced);
        var entries = ReadFolderChain(_folder.Root, out var partial);
        Assert.True(
            Number(entries[^1], "seq") >= reported,
            $"the chain ends at seq {Number(entries[^1], "seq")}, before the reported {reported}");
        var files = LogFiles(_folder.Root);
        Assert.True(files.Count >= 2, $"{files.Count} log file: no rotation");

        // Killed just after a rotation, the last file holds no complete entry yet; the restart then begins it (AUD-7).
        var lastFileEmpty = ReadEntries(files[^1], out _).Count == 0;

        // The killed writer left its owner record (section 7.5), which no heartbeat moves on any more: the new writer
        // takes the folder over once the record has not changed for its stale time, here 3 s rather than 30, and reads
        // it back two heartbeats later, here 1 s rather than 10. A heartbeat that takes an interval faults the writer,
        // so the interval stays well above what a forced write of one small file takes on a busy machine.
        Assert.True(File.Exists(_folder.PathOf("gravenward.owner")), "the killed writer left no owner record");
        var restart = TestWriters.Options(
            _folder.Root,
            ownerHeartbeatInterval: TimeSpan.FromMilliseconds(500),
            ownerStaleAfter: TimeSpan.FromSeconds(3));
        await using (var writer = await TestWriters.StartAsync(restart))
        {
            var after = await writer.AppendAsync(new JsonObject { ["type"] = "after" }, cancellationToken);
            Assert.True(after.IsWritten, $"{after.Status}");
        }

        // The lines before the crash are unchanged (AUD-2), and the chain goes on from the last of them.
        var recovered = ReadFolderChain(_folder.Root);
        Assert.True(
            entries.Select(entry => Text(entry, "hash")).SequenceEqual(recovered.Take(entries.Count).Select(entry => Text(entry, "hash"))),
            "the entries written before the crash changed");
        var expected = (lastFileEmpty ? "file_rotated," : string.Empty)
            + (partial.Length > 0 ? "chain_recovered," : string.Empty)
            + "gateway_start,after";
        Assert.Equal(expected, Types(recovered.Skip(entries.Count)));
        if (partial.Length > 0)
        {
            Assert.Equal(partial, _folder.ReadBytes(Path.GetFileName(files[^1]) + ".partial"));

            // A new process has had no fsync fail, so the one chain_recovered is for the moved line (section 7.6).
            var moved = Assert.Single(recovered.Skip(entries.Count), entry => Text(entry, "type") == "chain_recovered");
            Assert.Equal("partial_line", Text(moved, "reason"));
            Assert.Equal(partial.Length, Number(moved, "partial_bytes"));
        }
    }

    private Process StartStress()
    {
        var stressDll = StressDll();
        var startInfo = new ProcessStartInfo(DotnetHost())
        {
            WorkingDirectory = Path.GetDirectoryName(stressDll)!,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        startInfo.ArgumentList.Add(stressDll);
        startInfo.ArgumentList.Add(_folder.Root);
        startInfo.ArgumentList.Add("1");

        var process = new Process { StartInfo = startInfo };
        process.OutputDataReceived += (_, line) => OnOutput(line.Data);
        process.ErrorDataReceived += (_, line) => Append(line.Data);
        try
        {
            Assert.True(process.Start(), "the stress process did not start");
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            return process;
        }
        catch
        {
            // A process that started must not be left running, writing to a folder that is about to be deleted.
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
            {
                // It never started, has already exited, or cannot be killed; the first error is the one to report.
            }

            process.Dispose();
            throw;
        }
    }

    // "synced <seq>" lines come in order, from one reader.
    private void OnOutput(string? line)
    {
        if (line is not null
            && line.StartsWith(_syncedPrefix, StringComparison.Ordinal)
            && long.TryParse(line.AsSpan(_syncedPrefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var seq))
        {
            Interlocked.Exchange(ref _lastSynced, seq);
            return;
        }

        Append(line);
    }

    private void Append(string? line)
    {
        if (line is null)
        {
            return;
        }

        lock (_output)
        {
            _output.AppendLine(line);
        }
    }

    private string Output()
    {
        lock (_output)
        {
            return _output.ToString();
        }
    }

    private static string StressDll()
    {
        var path = typeof(AuditCrashTests).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .SingleOrDefault(attribute => string.Equals(attribute.Key, _stressDllKey, StringComparison.Ordinal))?.Value;
        if (string.IsNullOrEmpty(path))
        {
            throw new InvalidOperationException($"The test assembly has no {_stressDllKey} metadata; see the csproj.");
        }

        Assert.True(File.Exists(path), $"{path} does not exist; build the tool first.");
        Assert.True(File.Exists(Path.ChangeExtension(path, ".runtimeconfig.json")), $"{path} has no runtimeconfig.json beside it.");
        return path;
    }

    // The same dotnet host as the test where it runs under one; otherwise the one the dotnet CLI names, or PATH's.
    private static string DotnetHost()
    {
        var current = Environment.ProcessPath;
        if (current is not null
            && string.Equals(Path.GetFileNameWithoutExtension(current), "dotnet", StringComparison.OrdinalIgnoreCase))
        {
            return current;
        }

        var hostPath = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH");
        return !string.IsNullOrEmpty(hostPath) && File.Exists(hostPath) ? hostPath : "dotnet";
    }
}
