namespace Gravenward.Audit.Canonical;

/// <summary>The message names the rule only; it never holds any of the input (AUD-11).</summary>
public sealed class CanonicalJsonException : Exception
{
    public CanonicalJsonException()
        : this(CanonicalJsonError.None)
    {
    }

    public CanonicalJsonException(string message)
        : base(message)
    {
    }

    public CanonicalJsonException(string message, Exception innerException)
        : base(message, innerException)
    {
    }

    public CanonicalJsonException(CanonicalJsonError error)
        : this(error, null)
    {
    }

    public CanonicalJsonException(CanonicalJsonError error, Exception? innerException)
        : base(Describe(error), innerException)
    {
        Error = error;
    }

    public CanonicalJsonError Error { get; }

    private static string Describe(CanonicalJsonError error) => error switch
    {
        CanonicalJsonError.None => "the value has no canonical JSON form",
        CanonicalJsonError.InvalidJson => "the input is not a single JSON value",
        CanonicalJsonError.ByteOrderMark => "the input starts with a byte order mark",
        CanonicalJsonError.InvalidUtf8 => "the input is not valid UTF-8",
        CanonicalJsonError.LoneSurrogate => "a string or member name holds an unpaired surrogate",
        CanonicalJsonError.InvalidString => "a string or member name could not be decoded",
        CanonicalJsonError.DuplicateMemberName => "an object has two members with the same name",
        CanonicalJsonError.Fraction => "a number has a fraction",
        CanonicalJsonError.Exponent => "a number has an exponent",
        CanonicalJsonError.NegativeZero => "a number is -0",
        CanonicalJsonError.IntegerOutOfRange => "an integer is outside -(2^53 - 1) to 2^53 - 1",
        CanonicalJsonError.TooDeep => "arrays and objects are nested more than 64 deep",
        CanonicalJsonError.NullValue => "a value is null",
        CanonicalJsonError.UnsupportedValue => "a value is not a string, integer, boolean, array or object",
        CanonicalJsonError.NotAnObject => "an audit entry must be a JSON object",
        _ => "the value has no canonical JSON form",
    };
}
