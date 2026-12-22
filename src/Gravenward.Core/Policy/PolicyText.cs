using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace Gravenward.Core.Policy;

/// <summary>Checks on single values from the policy file. Each check returns a problem, or null when the value is fine.</summary>
internal static partial class PolicyText
{
    private const int _maxShownLength = 64;

    /// <summary>IDs and issuer names: letters, numbers, <c>-</c> and <c>_</c> only (section 6.2).</summary>
    public static bool IsValidId(string value)
    {
        if (value.Length == 0)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_')
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// A SOAP operation name: ASCII letters, digits, <c>_</c>, <c>-</c> and <c>.</c>, not starting with a digit, <c>-</c> or <c>.</c>.
    /// Same rule as the schema pattern <c>^[A-Za-z_][A-Za-z0-9_.-]*$</c>.
    /// </summary>
    public static bool IsValidSoapOperation(string value)
    {
        if (value.Length == 0 || !(char.IsAsciiLetter(value[0]) || value[0] == '_'))
        {
            return false;
        }

        foreach (var c in value.AsSpan(1))
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '_' && c != '-' && c != '.')
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Checks a rule <c>path</c> or a <c>match.path_prefix</c> (mirrors POL-7). Segment wildcards are allowed only in rule paths:
    /// <c>*</c> and <c>**</c> as whole segments, <c>**</c> only last. A trailing slash is allowed.
    /// </summary>
    public static string? CheckPath(string value, string key, bool allowWildcards)
    {
        if (!value.StartsWith('/'))
        {
            return $"'{key}' must start with '/'";
        }

        foreach (var c in value)
        {
            if (c is '%' or '\\' or ';' || char.IsControl(c))
            {
                return $"'{key}' must not contain '%', '\\', ';' or control characters";
            }
        }

        var segments = value[1..].Split('/');
        for (var i = 0; i < segments.Length; i++)
        {
            var segment = segments[i];
            if (segment.Length == 0)
            {
                if (i == segments.Length - 1)
                {
                    // Trailing slash, or the root path "/".
                    continue;
                }

                return $"'{key}' must not contain empty segments ('//')";
            }

            if (segment is "." or "..")
            {
                return $"'{key}' must not contain '.' or '..' segments";
            }

            if (!segment.Contains('*'))
            {
                continue;
            }

            if (!allowWildcards)
            {
                return $"'{key}' must not contain '*'";
            }

            if (segment is not ("*" or "**"))
            {
                return $"'{key}': '*' and '**' must be whole segments";
            }

            var isLast = i == segments.Length - 1 || (i == segments.Length - 2 && segments[^1].Length == 0);
            if (segment == "**" && !isLast)
            {
                return $"'{key}': '**' is only allowed as the last segment";
            }
        }

        return null;
    }

    /// <summary>Checks a <c>match.host</c>: an exact DNS host name or IPv4 address, with no scheme, port, path or wildcard.</summary>
    public static string? CheckHost(string value)
    {
        if (value.Contains("://", StringComparison.Ordinal))
        {
            return "'host' must not include a scheme such as https://";
        }

        // An IPv6 literal ("[::1]", "fe80::1") would otherwise read as a host with a port.
        if (value.StartsWith('[') || value.IndexOf(':') != value.LastIndexOf(':'))
        {
            return "IPv6 addresses are not supported in match.host";
        }

        if (value.Contains('/'))
        {
            return "'host' must not contain '/'";
        }

        if (value.Contains(':'))
        {
            return "'host' must not include a port";
        }

        if (value.Contains('*'))
        {
            return "'host' must not contain a wildcard";
        }

        foreach (var c in value)
        {
            if (char.IsWhiteSpace(c))
            {
                return "'host' must not contain spaces";
            }
        }

        const string invalid = "'host' must be a valid host name or IPv4 address";
        if (value.Length > 253)
        {
            return invalid;
        }

        foreach (var label in value.Split('.'))
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-')
            {
                return invalid;
            }

            foreach (var c in label)
            {
                if (!char.IsAsciiLetterOrDigit(c) && c != '-')
                {
                    return invalid;
                }
            }
        }

        return null;
    }

    /// <summary>Removes one trailing <c>/</c>, so <c>/a/</c> and <c>/a</c> compare equal.</summary>
    public static string TrimOneTrailingSlash(string value) => value.EndsWith('/') ? value[..^1] : value;

    /// <summary>
    /// Counts the PEM <c>CERTIFICATE</c> blocks in <paramref name="pem"/> that parse as X.509 certificates.
    /// Returns null when any <c>-----BEGIN</c> in the text does not start a complete, well-formed PEM block,
    /// or when a certificate block does not parse, even if other certificates in the file are fine.
    /// Other well-formed PEM blocks are ignored.
    /// </summary>
    public static int? CountPemCertificates(string pem)
    {
        const string begin = "-----BEGIN";
        var text = pem.AsSpan();
        var count = 0;
        while (true)
        {
            var start = text.IndexOf(begin, StringComparison.Ordinal);
            if (start < 0)
            {
                return count;
            }

            text = text[start..];

            // The block must start right here; if TryFind skips ahead, this one is incomplete or malformed.
            if (!PemEncoding.TryFind(text, out var fields) || fields.Location.Start.Value != 0)
            {
                return null;
            }

            if (text[fields.Label] is "CERTIFICATE")
            {
                var der = new byte[fields.DecodedDataLength];
                if (!Convert.TryFromBase64Chars(text[fields.Base64Data], der, out var written))
                {
                    return null;
                }

                try
                {
                    X509CertificateLoader.LoadCertificate(der.AsSpan(0, written)).Dispose();
                }
                catch (CryptographicException)
                {
                    return null;
                }

                count++;
            }

            text = text[fields.Location.End..];
        }
    }

    /// <summary>
    /// True when a plain (unquoted) YAML scalar would be read as a number, boolean, null or date rather than text,
    /// under the YAML 1.2 core schema or the older YAML 1.1 rules that many editors and tools still use.
    /// The schema only accepts strings for these fields, so the loader rejects such values too; quoting them makes them text.
    /// </summary>
    public static bool ResolvesAsNonString(string plainValue) =>
        plainValue.Length == 0 || NonStringPlainScalar().IsMatch(plainValue);

    /// <summary>A value from the file made safe to put in an error message: control characters replaced, length capped.</summary>
    public static string Show(string value) => Show(value, _maxShownLength);

    /// <summary>As <see cref="Show(string)"/>, with a chosen length cap.</summary>
    public static string Show(string value, int maxLength)
    {
        var shown = value.Length > maxLength ? value.AsSpan(0, maxLength) : value.AsSpan();
        var builder = new StringBuilder(shown.Length + 3);
        foreach (var c in shown)
        {
            builder.Append(char.IsControl(c) ? '?' : c);
        }

        if (value.Length > maxLength)
        {
            builder.Append("...");
        }

        return builder.ToString();
    }

    // Null (~, null), booleans (true/false and YAML 1.1 yes/no/on/off), integers (decimal, 0o, 0x, YAML 1.1 0b, '_' and
    // base 60), floats (including .inf and .nan) and YAML 1.1 dates, each in the spellings YAML resolves.
    [GeneratedRegex(
        @"\A(?:~|null|Null|NULL"
        + @"|true|True|TRUE|false|False|FALSE|yes|Yes|YES|no|No|NO|on|On|ON|off|Off|OFF"
        + @"|[-+]?(?:[0-9][0-9_]*|0b[01_]+|0o[0-7]+|0x[0-9a-fA-F_]+|[1-9][0-9_]*(?::[0-5]?[0-9])+)"
        + @"|[-+]?(?:[0-9][0-9_]*(?:\.[0-9_]*)?|\.[0-9_]+)(?:[eE][-+]?[0-9]+)?"
        + @"|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*"
        + @"|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)"
        + @"|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:(?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?)?"
        + @")\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex NonStringPlainScalar();
}
