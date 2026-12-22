using Gravenward.Core.Policy;

namespace Gravenward.Core.Paths;

/// <summary>
/// A rule's <c>path</c> pattern (POL-4): literal segments, <c>*</c> for exactly one segment, and <c>**</c> as the last
/// segment for zero or more segments. One trailing slash is ignored on both the pattern and the path, so <c>/a/</c>
/// equals <c>/a</c>. Literal segments compare case-insensitively unless the route sets <c>case_sensitive_paths</c> (POL-8).
/// </summary>
public sealed class PathPattern
{
    private const string _oneSegment = "*";
    private const string _anyDepth = "**";

    // The segments before any trailing "**". A "*" entry matches any one segment.
    private readonly string[] _segments;
    private readonly bool _endsWithAnyDepth;

    private PathPattern(string text, string[] segments, bool endsWithAnyDepth)
    {
        Text = text;
        _segments = segments;
        _endsWithAnyDepth = endsWithAnyDepth;
    }

    /// <summary>The pattern as written in the policy file.</summary>
    public string Text { get; }

    /// <summary>
    /// Parses a rule path. Accepts exactly what the policy loader accepts for a rule <c>path</c>, so for a loaded policy
    /// this never throws; it is a guard for other callers.
    /// </summary>
    /// <exception cref="ArgumentException">The pattern is not a valid rule path.</exception>
    public static PathPattern Parse(string pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);

        var problem = PolicyText.CheckPath(pattern, "path", allowWildcards: true);
        if (problem is not null)
        {
            throw new ArgumentException(problem, nameof(pattern));
        }

        // CheckPath made sure the pattern starts with '/' and has no empty segment except a trailing one.
        var body = pattern[1..];
        if (body.EndsWith('/'))
        {
            body = body[..^1];
        }

        var segments = body.Length == 0 ? Array.Empty<string>() : body.Split('/');
        var endsWithAnyDepth = segments.Length > 0 && segments[^1] == _anyDepth;
        if (endsWithAnyDepth)
        {
            segments = segments[..^1];
        }

        return new PathPattern(pattern, segments, endsWithAnyDepth);
    }

    /// <summary>
    /// True when <paramref name="path"/> fits this pattern. The path must already have passed <see cref="PathCheck"/>
    /// (section 6.3 step 2). A path that does not pass it throws, so a missed step 2 ends in an internal error, which
    /// the decision engine turns into a deny (NFR-2), instead of a deny rule silently not matching.
    /// </summary>
    /// <exception cref="ArgumentException">The path does not pass <see cref="PathCheck"/>.</exception>
    public bool Matches(string path, bool caseSensitive)
    {
        // The short-name check depends on the route (allow_tilde_digit), so step 2 decides it; the rest must hold here.
        if (!PathCheck.IsAllowed(path, allowTildeDigit: true))
        {
            throw new ArgumentException("The path must pass PathCheck before it is matched.", nameof(path));
        }

        var comparison = caseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;

        // After removing one trailing slash, the rest is empty (the root path) or "/segment/segment...".
        // PathCheck guarantees that no segment in it is empty, so "*" never matches an empty segment.
        var rest = path.AsSpan();
        if (rest[^1] == '/')
        {
            rest = rest[..^1];
        }

        foreach (var expected in _segments)
        {
            if (rest.IsEmpty)
            {
                return false;
            }

            rest = rest[1..];
            var end = rest.IndexOf('/');
            var segment = end < 0 ? rest : rest[..end];
            rest = rest[segment.Length..];

            if (expected != _oneSegment && !segment.Equals(expected, comparison))
            {
                return false;
            }
        }

        return _endsWithAnyDepth || rest.IsEmpty;
    }

    /// <inheritdoc/>
    public override string ToString() => Text;
}
