using Gravenward.Audit.Writing;
using Gravenward.Core.Policy;

namespace Gravenward.Cli.Verify;

/// <summary>
/// Audit folders as the verify tool reads them, and <c>--all-instances</c> (section 7.8): a parent folder with one
/// instance folder per subfolder, each checked as its own chain. A subfolder's instance is the one its
/// <c>instance_id</c> file names, not the subfolder's name. Subfolders with neither an <c>instance_id</c> file nor log
/// files are passed over. Nothing is written (VER-5).
/// </summary>
internal static class InstanceFolders
{
    private const int _maxShownLength = 200;

    /// <summary>The folder's log files, in number order (section 7.5).</summary>
    public static List<LogFile> ListLogFiles(string folder) => [.. AuditFolder.ListLogFiles(folder).Select(ToLogFile)];

    public static LogFile ToLogFile(string path)
    {
        var name = Path.GetFileName(path);
        int? number = AuditFolder.TryParseLogFileName(name, out var parsed) ? parsed : null;
        return new LogFile(path, name, number, new FileInfo(path).Length);
    }

    /// <summary>
    /// The folder's <c>instance_id</c>, or null when the file is missing or does not read. Every entry must then be of
    /// that instance, and anchors are compared for it.
    /// </summary>
    public static string? ReadInstanceId(string folder)
    {
        var path = Path.Combine(folder, AuditFolder.InstanceIdFileName);
        try
        {
            return File.Exists(path) && AuditFolder.TryReadInstanceId(path, out var instanceId) ? instanceId : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Checks each instance folder of <paramref name="parent"/>, in ordinal name order, with the anchors for its
    /// instance; anchors for an instance that no folder holds are log_missing. Null when no subfolder is an instance
    /// folder.
    /// </summary>
    /// <exception cref="VerifyInputException">A file cannot be read.</exception>
    /// <exception cref="VerifyUsageException">Two instance folders have the same <c>instance_id</c>.</exception>
    public static AllInstancesReport? Verify(string parent, IReadOnlyList<Anchor>? anchors)
    {
        var folders = new List<InstanceFolder>();
        foreach (var path in Directory.EnumerateDirectories(parent).Order(StringComparer.Ordinal))
        {
            var name = Path.GetFileName(path);
            try
            {
                var files = ListLogFiles(path);
                var instanceId = ReadInstanceId(path);
                if (files.Count == 0 && instanceId is null)
                {
                    continue;
                }

                // A folder whose instance_id file is missing is a problem, but its entries' instance keeps its anchors
                // from being reported as a log missing.
                var named = instanceId ?? ChainVerifier.PeekInstanceId(files);
                folders.Add(new InstanceFolder(name, path, files, instanceId, named is null ? null : AnchorFile.NormalizeInstanceId(named)));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new VerifyInputException($"cannot read the instance folder {Show(name)}: {ex.Message}", ex);
            }
        }

        if (folders.Count == 0)
        {
            return null;
        }

        // Section 7.8: one chain per instance, so two folders holding one instance_id cannot both be it.
        if (folders.Where(folder => folder.InstanceId is not null)
                .GroupBy(folder => folder.Instance, StringComparer.Ordinal)
                .FirstOrDefault(group => group.Skip(1).Any()) is { } shared)
        {
            var names = shared.Select(folder => Show(folder.Name)).ToArray();
            throw new VerifyUsageException(
                $"the instance folders {string.Join(", ", names[..^1])} and {names[^1]} have the same instance_id {Show(shared.Key!)}; with --all-instances, each instance must have one folder");
        }

        var byInstance = (anchors ?? []).GroupBy(anchor => anchor.InstanceId, StringComparer.Ordinal).ToList();
        var reports = new List<InstanceFolderReport>();
        foreach (var folder in folders)
        {
            List<Anchor>? own = null;
            if (anchors is not null)
            {
                own = [.. byInstance.Where(group => string.Equals(group.Key, folder.Instance, StringComparison.Ordinal)).SelectMany(group => group)];
            }

            try
            {
                reports.Add(new InstanceFolderReport(
                    folder.Name,
                    ChainVerifier.Verify(folder.Files, folder.Path, folder.InstanceId, own, instanceFolder: true)));
            }
            catch (VerifyInputException ex)
            {
                throw new VerifyInputException($"in the instance folder {Show(folder.Name)}: {ex.Message}", ex);
            }
        }

        var held = folders.Select(folder => folder.Instance).OfType<string>().ToHashSet(StringComparer.Ordinal);
        var logMissing = byInstance
            .Where(group => !held.Contains(group.Key))
            .Select(group => new AnchorProblem(VerifyNames.LogMissing, group.Key, null, group.First().Line, group.Count()))
            .ToList();
        return new AllInstancesReport
        {
            Instances = reports,
            LogMissing = anchors is null ? null : logMissing.Take(ChainVerifier.MaxAnchorsListed).ToList(),
            LogMissingCount = logMissing.Count,
        };
    }

    private static string Show(string value) => PolicyText.Show(value, _maxShownLength);

    // Instance is the instance its anchors are compared for: normalized as anchors are (AnchorFile.NormalizeInstanceId).
    private sealed record InstanceFolder(string Name, string Path, List<LogFile> Files, string? InstanceId, string? Instance);
}
