namespace Gravenward.Audit.Canonical;

/// <summary>Why an input has no canonical form (docs/audit-format.md, "Allowed input").</summary>
public enum CanonicalJsonError
{
    None,

    /// <summary>
    /// Not a single JSON value: a syntax error, a comment, a trailing comma, trailing content or no value at all.
    /// </summary>
    InvalidJson,

    ByteOrderMark,

    InvalidUtf8,

    /// <summary>A string or member name holds an unpaired surrogate, written raw or escaped.</summary>
    LoneSurrogate,

    /// <summary>
    /// Serializing a <see cref="System.Text.Json.JsonElement"/> that did not come from
    /// <see cref="CanonicalJson.TryParse"/>: System.Text.Json could not decode one of its strings.
    /// </summary>
    InvalidString,

    DuplicateMemberName,

    Fraction,

    Exponent,

    NegativeZero,

    /// <summary>Outside -(2^53 - 1) to 2^53 - 1.</summary>
    IntegerOutOfRange,

    /// <summary>Arrays and objects nested more than 64 deep.</summary>
    TooDeep,

    /// <summary>
    /// JSON <c>null</c>, or a null <see cref="System.Text.Json.Nodes.JsonNode"/>: a field with no value is left out
    /// (section 7.3).
    /// </summary>
    NullValue,

    /// <summary>A node value that is not a string, integer or boolean, such as a double or a date.</summary>
    UnsupportedValue,

    /// <summary>An audit entry that is not a JSON object.</summary>
    NotAnObject,
}
