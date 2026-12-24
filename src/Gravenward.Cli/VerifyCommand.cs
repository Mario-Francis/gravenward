using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Gravenward.Audit.Writing;
using Gravenward.Cli.Verify;
using Gravenward.Core.Policy;

namespace Gravenward.Cli;

/// <summary>
/// VER-1 to VER-5: <c>gravenward verify</c>. Checks one log file, or an audit folder's log files as one chain, with no
/// gateway running and without changing any file, and compares the chain with exported anchors. Exit codes follow VER-4.
/// </summary>
internal static class VerifyCommand
{
    public const string Usage = """
        Usage: gravenward verify <file-or-folder> [--anchors <file>] [--all-instances] [--json]

        Checks an audit log without the gateway and without changing any file.

          <file-or-folder>   One log file, checked on its own; or an audit folder, whose audit-NNNNNN.jsonl files are
                             checked as one chain, in number order. A file checked on its own under another name may
                             start at any seq, so a deleted first line is not found there.
          --anchors <file>   Compare the chain with anchors exported from the monitoring system: JSON Lines with
                             instance_id, seq and hash on each line. Anchors for another instance are listed as other
                             instance, not checked.
          --all-instances    The folder holds one audit folder per instance: check each as its own chain, for the
                             instance its instance_id file names, and report an anchored instance with no folder as
                             log_missing. Two folders with the same instance_id are a usage error.
          --json             Print one JSON object instead of text lines.
          --help             Print this help.

        Reports OK or the first problem in the chain (bad_json, changed_entry, missing_entry, reordered_entry,
        break_between_files, possible_loss_after_fsync_failure), with its file, line and seq; then warnings
        (ts_backwards, partial_last_line, unrecorded_partial), which do not fail the check; then how the anchors compare
        (matched, hash_differs, missing_from_chain, outside_retained_log, outside_checked_file, not_checked,
        other_instance_not_checked, log_missing). Two anchors with one seq and different hashes are hash_differs. A seq
        gap or a line starting with NUL bytes after the last_synced_seq of a later fsync_failed record is a possible
        loss. A folder with an instance_id file and no log file yet is an empty chain.

        Exit codes: 0 OK (warnings allowed), 1 a problem was found, 2 usage or input error.
        """;

    private const string _help = "--help";
    private const string _json = "--json";
    private const string _anchors = "--anchors";
    private const string _allInstances = "--all-instances";
    private const int _maxShownLength = 200;
    private const string _noLogFiles = "no log files yet";
    private const string _otherInstanceNotChecked = "other_instance_not_checked";
    private const string _indent = "  ";

    // args are the arguments after "verify". Returns the process exit code.
    public static int Run(IReadOnlyList<string> args, TextWriter stdout, TextWriter stderr)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);

        // Errors are printed as JSON too once --json is anywhere among the arguments, even when parsing stops before it.
        var errors = new Errors(stdout, stderr, args.Contains(_json, StringComparer.Ordinal));
        var options = new Options();
        if (Parse(args, options) is { } parseProblem)
        {
            return errors.Usage(parseProblem);
        }

        if (options.Help)
        {
            stdout.WriteLine(Usage);
            return 0;
        }

        if (options.Path is not { } path)
        {
            return errors.Usage("a log file or audit folder to check is required");
        }

        // The anchors file first, so that a bad one stops before a long check.
        List<Anchor>? anchors = null;
        if (options.AnchorsPath is { } anchorsPath)
        {
            try
            {
                anchors = AnchorFile.Load(anchorsPath);
            }
            catch (AnchorFileException ex)
            {
                return errors.Input(ex.Message);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return errors.Input($"cannot read the anchors file {Show(anchorsPath)}: {ex.Message}");
            }
        }

        if (options.AllInstances)
        {
            return RunAllInstances(path, anchors, options.Json, errors, stdout);
        }

        VerifyReport report;
        try
        {
            if (Directory.Exists(path))
            {
                var files = InstanceFolders.ListLogFiles(path);
                var instanceId = InstanceFolders.ReadInstanceId(path);
                if (files.Count == 0 && instanceId is null)
                {
                    return errors.Input($"{Show(path)} holds no audit log files (audit-NNNNNN.jsonl) and no readable instance_id file");
                }

                report = ChainVerifier.Verify(files, path, instanceId, anchors);

                // Without an instance there is nothing to compare the anchors with, and a log emptied of its entries
                // would otherwise pass.
                if (anchors is not null && report is { InstanceId: null, Problem: null })
                {
                    return errors.Input(
                        $"cannot compare the anchors: {Show(path)} has no readable instance_id file and its log files hold no entries");
                }
            }
            else if (File.Exists(path))
            {
                report = ChainVerifier.Verify([InstanceFolders.ToLogFile(path)], folder: null, folderInstanceId: null, anchors);
            }
            else
            {
                return errors.Input($"{Show(path)} does not exist");
            }
        }
        catch (VerifyInputException ex)
        {
            return errors.Input(ex.Message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return errors.Input($"cannot read {Show(path)}: {ex.Message}");
        }

        if (options.Json)
        {
            WriteJson(report, stdout);
        }
        else
        {
            WriteText(report, stdout, string.Empty);
        }

        return report.HasProblem ? CliApp.ProblemFound : 0;
    }

    // Section 7.8: path is a parent folder with one instance folder per subfolder.
    private static int RunAllInstances(string path, List<Anchor>? anchors, bool asJson, Errors errors, TextWriter stdout)
    {
        AllInstancesReport? report;
        try
        {
            if (!Directory.Exists(path))
            {
                return File.Exists(path)
                    ? errors.Usage($"{_allInstances} needs a folder that holds one audit folder per instance, not a file")
                    : errors.Input($"{Show(path)} does not exist");
            }

            if (AuditFolder.ListLogFiles(path).Count > 0)
            {
                return errors.Usage(
                    $"{Show(path)} holds audit log files itself; with {_allInstances}, give the folder that holds one audit folder per instance");
            }

            report = InstanceFolders.Verify(path, anchors);
        }
        catch (VerifyUsageException ex)
        {
            return errors.Usage(ex.Message);
        }
        catch (VerifyInputException ex)
        {
            return errors.Input(ex.Message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return errors.Input($"cannot read {Show(path)}: {ex.Message}");
        }

        if (report is null)
        {
            return errors.Input($"{Show(path)} holds no instance folder: none of its folders has an instance_id file or audit log files");
        }

        if (asJson)
        {
            WriteJson(report, stdout);
        }
        else
        {
            WriteText(report, stdout);
        }

        return report.HasProblem ? CliApp.ProblemFound : 0;
    }

    // Returns the problem, or null. Stops at --help, so the help is printed whatever follows it.
    private static string? Parse(IReadOnlyList<string> args, Options options)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case _help:
                    options.Help = true;
                    return null;

                case _json or _allInstances:
                    if (!seen.Add(arg))
                    {
                        return $"{arg} may be given only once";
                    }

                    if (arg == _json)
                    {
                        options.Json = true;
                    }
                    else
                    {
                        options.AllInstances = true;
                    }

                    continue;

                case _anchors:
                    if (!seen.Add(arg))
                    {
                        return $"{arg} may be given only once";
                    }

                    // A value that starts with "--" is taken as a forgotten value, not as the value.
                    if (i + 1 >= args.Count || args[i + 1].Length == 0 || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        return $"{arg} needs a value";
                    }

                    options.AnchorsPath = args[++i];
                    continue;
            }

            if (arg.StartsWith('-'))
            {
                return $"unknown option '{PolicyText.Show(arg, 40)}'";
            }

            if (arg.Length == 0)
            {
                return "the log file or audit folder must not be empty";
            }

            if (options.Path is not null)
            {
                return "only one log file or audit folder may be given";
            }

            options.Path = arg;
        }

        return null;
    }

    // Names and IDs from files and arguments: control characters replaced and the length capped.
    private static string Show(string value) => PolicyText.Show(value, _maxShownLength);

    private static string Where(VerifyFinding finding)
    {
        var text = new StringBuilder(Show(finding.File));
        if (finding.Line is { } line)
        {
            text.Append(CultureInfo.InvariantCulture, $" line {line}");
        }

        if (finding.Seq is { } seq)
        {
            text.Append(CultureInfo.InvariantCulture, $" seq {seq}");
        }

        return text.ToString();
    }

    private static string Count(long count, string one, string many) =>
        string.Create(CultureInfo.InvariantCulture, $"{count} {(count == 1 ? one : many)}");

    // Each line starts with indent, which sets one instance folder's lines apart with --all-instances.
    private static void WriteText(VerifyReport report, TextWriter stdout, string indent)
    {
        if (report.Problem is { } problem)
        {
            stdout.WriteLine($"{indent}problem: {problem.Type}: {Where(problem)}: {problem.Detail}");
        }

        var checkedLine = new StringBuilder(indent).Append("checked: ")
            .Append(Count(report.Files, "file", "files"))
            .Append(", ")
            .Append(Count(report.Entries, "entry", "entries"));
        if (report.FirstSeq is { } first && report.LastSeq is { } last)
        {
            checkedLine.Append(CultureInfo.InvariantCulture, $", seq {first} to {last}");
        }

        if (report.InstanceId is { } instanceId)
        {
            checkedLine.Append(", instance ").Append(Show(instanceId));
        }

        stdout.WriteLine(checkedLine.ToString());
        if (report.NoLogFiles)
        {
            stdout.WriteLine($"{indent}note: {_noLogFiles}: the folder's instance_id names a chain with no entries yet (section 7.5)");
        }

        foreach (var warning in report.Warnings)
        {
            stdout.WriteLine($"{indent}warning: {warning.Type}: {Where(warning)}: {warning.Detail}");
        }

        if (report.WarningCount > report.Warnings.Count)
        {
            stdout.WriteLine($"{indent}warning: {Count(report.WarningCount - report.Warnings.Count, "more warning", "more warnings")} not shown");
        }

        if (report.Anchors is { } anchors)
        {
            WriteAnchorsText(anchors, stdout, indent);
        }

        stdout.WriteLine(report.HasProblem ? $"{indent}result: problem" : $"{indent}result: ok");
    }

    // A section per instance folder, then the anchored instances with no folder, then the overall result.
    private static void WriteText(AllInstancesReport report, TextWriter stdout)
    {
        foreach (var instance in report.Instances)
        {
            stdout.WriteLine($"instance folder {Show(instance.Folder)}:");
            WriteText(instance.Report, stdout, _indent);
        }

        if (report.LogMissing is { } logMissing)
        {
            foreach (var problem in logMissing)
            {
                stdout.WriteLine(AnchorProblemText(problem));
            }

            if (report.LogMissingCount > logMissing.Count)
            {
                stdout.WriteLine($"anchor problem: {Count(report.LogMissingCount - logMissing.Count, "more log missing", "more logs missing")} not shown");
            }
        }

        var summary = new StringBuilder("checked: ")
            .Append(Count(report.Instances.Count, "instance folder", "instance folders"))
            .Append(CultureInfo.InvariantCulture, $", {report.InstancesWithAProblem} with a problem");
        if (report.LogMissing is not null)
        {
            summary.Append(CultureInfo.InvariantCulture, $", {report.LogMissingCount} {VerifyNames.LogMissing}");
        }

        stdout.WriteLine(summary.ToString());
        stdout.WriteLine(report.HasProblem ? "result: problem" : "result: ok");
    }

    private static void WriteAnchorsText(AnchorReport anchors, TextWriter stdout, string indent)
    {
        (int Count, string Name)[] counts =
        [
            (anchors.Matched, VerifyNames.Matched),
            (anchors.HashDiffers, VerifyNames.HashDiffers),
            (anchors.MissingFromChain, VerifyNames.MissingFromChain),
            (anchors.OutsideRetainedLog, VerifyNames.OutsideRetainedLog),
            (anchors.OutsideCheckedFile, VerifyNames.OutsideCheckedFile),
            (anchors.NotChecked, VerifyNames.NotChecked),
            (anchors.OtherInstance, _otherInstanceNotChecked),
            (anchors.LogMissing, VerifyNames.LogMissing),
        ];
        stdout.WriteLine(indent + "anchors: " + string.Join(", ", counts.Select(count =>
            string.Create(CultureInfo.InvariantCulture, $"{count.Count} {count.Name}"))));
        foreach (var problem in anchors.Problems)
        {
            stdout.WriteLine(indent + AnchorProblemText(problem));
        }

        if (anchors.ProblemCount > anchors.Problems.Count)
        {
            stdout.WriteLine($"{indent}anchor problem: {Count(anchors.ProblemCount - anchors.Problems.Count, "more problem", "more problems")} not shown");
        }

        // Section 7.8: listed, and left out of the exit code.
        if (anchors.OtherInstanceCount > 0)
        {
            var listed = string.Join(", ", anchors.OtherInstances.Select(other =>
                $"{Show(other.InstanceId)} ({Count(other.Anchors, "anchor", "anchors")})"));
            var more = anchors.OtherInstanceCount > anchors.OtherInstances.Count
                ? $" and {Count(anchors.OtherInstanceCount - anchors.OtherInstances.Count, "more instance", "more instances")}"
                : string.Empty;
            stdout.WriteLine($"{indent}note: other instance, not checked: {listed}{more}");
        }
    }

    private static string AnchorProblemText(AnchorProblem problem)
    {
        var text = problem.Type == VerifyNames.LogMissing
            ? string.Create(CultureInfo.InvariantCulture,
                $"anchor problem: {problem.Type}: anchors line {problem.Line}: instance {Show(problem.InstanceId)} has {Count(problem.Anchors, "anchor", "anchors")} and no instance folder here")
            : string.Create(CultureInfo.InvariantCulture,
                $"anchor problem: {problem.Type}: anchors line {problem.Line}: instance {Show(problem.InstanceId)} seq {problem.Seq}");
        return problem.Detail is { } detail ? $"{text}: {detail}" : text;
    }

    private static void WriteJson(VerifyReport report, TextWriter stdout)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using var json = new Utf8JsonWriter(buffer);
        json.WriteStartObject();
        WriteChainMembers(json, report);
        json.WriteEndObject();
        json.Flush();
        stdout.WriteLine(Encoding.UTF8.GetString(buffer.WrittenSpan));
    }

    // Section 7.8: the overall result, one object per instance folder with the members one chain has, and the anchored
    // instances with no folder.
    private static void WriteJson(AllInstancesReport report, TextWriter stdout)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using var json = new Utf8JsonWriter(buffer);
        json.WriteStartObject();
        json.WriteString("result", report.HasProblem ? "problem" : "ok");
        json.WriteStartArray("instances");
        foreach (var instance in report.Instances)
        {
            json.WriteStartObject();
            json.WriteString("folder", instance.Folder);
            WriteChainMembers(json, instance.Report);
            json.WriteEndObject();
        }

        json.WriteEndArray();
        if (report.LogMissing is { } logMissing)
        {
            json.WriteStartObject("anchors");
            json.WriteNumber(VerifyNames.LogMissing, report.LogMissingCount);
            json.WriteStartArray("problems");
            foreach (var problem in logMissing)
            {
                WriteAnchorProblem(json, problem);
            }

            json.WriteEndArray();
            json.WriteNumber("problem_count", report.LogMissingCount);
            json.WriteEndObject();
        }

        json.WriteStartObject("checked");
        json.WriteNumber("instance_folders", report.Instances.Count);
        json.WriteNumber("with_a_problem", report.InstancesWithAProblem);
        json.WriteEndObject();
        json.WriteEndObject();
        json.Flush();
        stdout.WriteLine(Encoding.UTF8.GetString(buffer.WrittenSpan));
    }

    private static void WriteChainMembers(Utf8JsonWriter json, VerifyReport report)
    {
        json.WriteString("result", report.HasProblem ? "problem" : "ok");
        if (report.Problem is { } problem)
        {
            json.WritePropertyName("problem");
            WriteFinding(json, problem);
        }

        json.WriteStartArray("warnings");
        foreach (var warning in report.Warnings)
        {
            WriteFinding(json, warning);
        }

        json.WriteEndArray();
        json.WriteNumber("warning_count", report.WarningCount);
        if (report.NoLogFiles)
        {
            json.WriteString("note", _noLogFiles);
        }

        if (report.Anchors is { } anchors)
        {
            WriteAnchorsJson(json, anchors);
        }

        json.WriteStartObject("checked");
        json.WriteNumber("files", report.Files);
        json.WriteNumber("entries", report.Entries);
        if (report.FirstSeq is { } first)
        {
            json.WriteNumber("first_seq", first);
        }

        if (report.LastSeq is { } last)
        {
            json.WriteNumber("last_seq", last);
        }

        if (report.InstanceId is { } instanceId)
        {
            json.WriteString("instance_id", instanceId);
        }

        json.WriteEndObject();
    }

    private static void WriteFinding(Utf8JsonWriter json, VerifyFinding finding)
    {
        json.WriteStartObject();
        json.WriteString("type", finding.Type);
        json.WriteString("file", finding.File);
        if (finding.Line is { } line)
        {
            json.WriteNumber("line", line);
        }

        if (finding.Seq is { } seq)
        {
            json.WriteNumber("seq", seq);
        }

        json.WriteString("detail", finding.Detail);
        json.WriteEndObject();
    }

    private static void WriteAnchorsJson(Utf8JsonWriter json, AnchorReport anchors)
    {
        json.WriteStartObject("anchors");
        json.WriteNumber(VerifyNames.Matched, anchors.Matched);
        json.WriteNumber(VerifyNames.HashDiffers, anchors.HashDiffers);
        json.WriteNumber(VerifyNames.MissingFromChain, anchors.MissingFromChain);
        json.WriteNumber(VerifyNames.OutsideRetainedLog, anchors.OutsideRetainedLog);
        json.WriteNumber(VerifyNames.OutsideCheckedFile, anchors.OutsideCheckedFile);
        json.WriteNumber(VerifyNames.NotChecked, anchors.NotChecked);
        json.WriteNumber(VerifyNames.OtherInstance, anchors.OtherInstance);
        json.WriteNumber(VerifyNames.LogMissing, anchors.LogMissing);
        json.WriteStartArray("problems");
        foreach (var problem in anchors.Problems)
        {
            WriteAnchorProblem(json, problem);
        }

        json.WriteEndArray();
        json.WriteNumber("problem_count", anchors.ProblemCount);
        json.WriteStartArray("other_instances");
        foreach (var other in anchors.OtherInstances)
        {
            json.WriteStartObject();
            json.WriteString("instance_id", other.InstanceId);
            json.WriteNumber("anchors", other.Anchors);
            json.WriteNumber("first_line", other.FirstLine);
            json.WriteEndObject();
        }

        json.WriteEndArray();
        json.WriteNumber("other_instance_count", anchors.OtherInstanceCount);
        json.WriteBoolean("all_instances", anchors.AllInstances);
        json.WriteEndObject();
    }

    private static void WriteAnchorProblem(Utf8JsonWriter json, AnchorProblem problem)
    {
        json.WriteStartObject();
        json.WriteString("type", problem.Type);
        json.WriteString("instance_id", problem.InstanceId);
        if (problem.Seq is { } seq)
        {
            json.WriteNumber("seq", seq);
        }
        else
        {
            json.WriteNumber("anchors", problem.Anchors);
        }

        json.WriteNumber("line", problem.Line);
        if (problem.Detail is { } detail)
        {
            json.WriteString("detail", detail);
        }

        json.WriteEndObject();
    }

    // VER-4: exit code 2, with the problem on stderr and, with --json, as one JSON object on stdout.
    private sealed class Errors(TextWriter stdout, TextWriter stderr, bool json)
    {
        public int Usage(string problem) => Report(problem, " (see 'gravenward verify --help')");

        public int Input(string problem) => Report(problem, string.Empty);

        private int Report(string problem, string hint)
        {
            stderr.WriteLine($"gravenward: {problem}{hint}");
            if (json)
            {
                var buffer = new ArrayBufferWriter<byte>();
                using (var writer = new Utf8JsonWriter(buffer))
                {
                    writer.WriteStartObject();
                    writer.WriteString("result", "error");
                    writer.WriteString("error", problem);
                    writer.WriteEndObject();
                }

                stdout.WriteLine(Encoding.UTF8.GetString(buffer.WrittenSpan));
            }

            return CliApp.UsageError;
        }
    }

    private sealed class Options
    {
        public bool Help { get; set; }

        public bool Json { get; set; }

        public bool AllInstances { get; set; }

        public string? Path { get; set; }

        public string? AnchorsPath { get; set; }
    }
}
