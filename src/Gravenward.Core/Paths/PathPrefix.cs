namespace Gravenward.Core.Paths;

/// <summary>
/// Route matching on <c>match.path_prefix</c> (section 6.3 step 1). A path matches a prefix when it equals the prefix or
/// continues it at a segment boundary, ignoring one trailing slash on both. Case rules follow POL-8.
/// </summary>
public static class PathPrefix
{
    /// <summary>
    /// True when <paramref name="path"/> is <paramref name="prefix"/> or lies under it: <c>/api/records</c> matches
    /// <c>/api/records</c>, <c>/api/records/</c> and <c>/api/records/1</c>, but not <c>/api/recordsX</c> or <c>/api</c>.
    /// The prefix <c>/</c> matches every path. The path is not checked here; that is section 6.3 step 2 (<see cref="PathCheck"/>).
    /// </summary>
    public static bool Matches(string prefix, string path, bool caseSensitive)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        ArgumentNullException.ThrowIfNull(path);

        var comparison = caseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

        // The root prefix "/" becomes empty here, which every path starting with '/' continues at a boundary.
        var trimmedPrefix = WithoutTrailingSlash(prefix);
        var trimmedPath = WithoutTrailingSlash(path);
        return trimmedPath.StartsWith(trimmedPrefix, comparison)
            && (trimmedPath.Length == trimmedPrefix.Length || trimmedPath[trimmedPrefix.Length] == '/');
    }

    /// <summary>
    /// The prefix with one trailing slash removed, keeping <c>/</c> for the root, so prefixes can be compared by length
    /// when picking the longest match.
    /// </summary>
    public static string Normalize(string prefix)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        return prefix.Length > 1 && prefix.EndsWith('/') ? prefix[..^1] : prefix;
    }

    private static ReadOnlySpan<char> WithoutTrailingSlash(string value) =>
        value.Length > 0 && value[^1] == '/' ? value.AsSpan(0, value.Length - 1) : value.AsSpan();
}
