namespace Gravenward.Core.Paths;

/// <summary>
/// Every value except <see cref="Allowed"/> is answered with 400 <c>path_rejected</c>; the specific value is only for
/// tests and debug logs, never for the caller.
/// </summary>
public enum PathCheckResult
{
    Allowed = 0,

    Empty,

    NoLeadingSlash,

    /// <summary><c>%</c>, <c>\</c>, <c>;</c> or <c>:</c> (<c>:</c> also covers <c>::$DATA</c> streams).</summary>
    ForbiddenCharacter,

    EmptySegment,

    DotSegment,

    ControlCharacter,

    /// <summary>A lone surrogate, or U+FFFD left by the decoder for bad UTF-8 bytes.</summary>
    InvalidUnicode,

    /// <summary>Windows/IIS treats a segment ending in <c>.</c> or a space as the shorter name.</summary>
    TrailingDotOrSpace,

    /// <summary><c>~</c> followed by a digit, like a Windows 8.3 short name.</summary>
    ShortName,

    /// <summary>
    /// U+FF0E, U+FF0F, U+FF3C or U+2215, which a backend's best-fit conversion can turn into <c>.</c>, <c>/</c> or
    /// <c>\</c>.
    /// </summary>
    LookalikeCharacter,
}
