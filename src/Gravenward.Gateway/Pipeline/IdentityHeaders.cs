using System.Text;

namespace Gravenward.Gateway.Pipeline;

/// <summary>RTE-5 and RTE-13: the identity headers the older system receives.</summary>
internal static class IdentityHeaders
{
    public const string Prefix = "X-Gravenward-";
    public const string Subject = "X-Gravenward-Subject";
    public const string Client = "X-Gravenward-Client";
    public const string RequestId = "X-Gravenward-Request-Id";

    private const string _hex = "0123456789ABCDEF";

    /// <summary>
    /// The UTF-8 bytes of <paramref name="value"/>, with every byte outside 0x21 to 0x7E, and <c>%</c>, as <c>%XX</c>, so a
    /// claim cannot add or split a header. Null for a null or empty value: the header is then not sent.
    /// </summary>
    public static string? Encode(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        var bytes = Encoding.UTF8.GetBytes(value);
        var encoded = new StringBuilder(bytes.Length);
        foreach (var b in bytes)
        {
            if (b is >= 0x21 and <= 0x7E && b != (byte)'%')
            {
                encoded.Append((char)b);
            }
            else
            {
                encoded.Append('%').Append(_hex[b >> 4]).Append(_hex[b & 0xF]);
            }
        }

        return encoded.ToString();
    }
}
