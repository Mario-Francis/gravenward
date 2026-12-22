namespace Gravenward.Core.Paths;

/// <summary>
/// The outcome of <see cref="PathCheck.Check"/>. Every value except <see cref="Allowed"/> is answered with
/// 400 <c>path_rejected</c>; the specific value is only for tests and debug logs, never for the caller.
/// </summary>
public enum PathCheckResult
{
    /// <summary>The path passed every POL-7 check.</summary>
    Allowed = 0,

    /// <summary>The path is null or empty.</summary>
    Empty,

    /// <summary>The path does not start with <c>/</c>.</summary>
    NoLeadingSlash,

    /// <summary>The path contains <c>%</c>, <c>\</c>, <c>;</c> or <c>:</c> (<c>:</c> also covers <c>::$DATA</c> streams).</summary>
    ForbiddenCharacter,

    /// <summary>The path contains <c>//</c>, an empty segment.</summary>
    EmptySegment,

    /// <summary>A segment is exactly <c>.</c> or <c>..</c>.</summary>
    DotSegment,

    /// <summary>The path contains a control character (U+0000 to U+001F, U+007F to U+009F).</summary>
    ControlCharacter,

    /// <summary>The path is not valid Unicode text (a lone surrogate, or U+FFFD left by the decoder for bad UTF-8 bytes).</summary>
    InvalidUnicode,

    /// <summary>A segment ends in <c>.</c> or a space, which Windows/IIS treats as the shorter name.</summary>
    TrailingDotOrSpace,

    /// <summary>A segment has <c>~</c> followed by a digit, like a Windows 8.3 short name, and the route does not allow it.</summary>
    ShortName,
}
