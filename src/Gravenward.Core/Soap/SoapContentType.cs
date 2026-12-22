using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace Gravenward.Core.Soap;

internal sealed class SoapContentType
{
    private const string _soap11MediaType = "text/xml";
    private const string _soap12MediaType = "application/soap+xml";
    private const string _xopMediaType = "application/xop+xml";

    private SoapContentType(SoapVersion version, string[] actions)
    {
        Version = version;
        Actions = actions;
    }

    public SoapVersion Version { get; }

    public string[] Actions { get; }

    // False means 400 invalid_soap_request: missing, multipart, MTOM, another media type, or parameters that cannot be
    // parsed. Rejecting what cannot be parsed keeps a hidden action parameter from going unchecked.
    public static bool TryParse(string? value, [NotNullWhen(true)] out SoapContentType? result)
    {
        result = null;
        if (value is null)
        {
            return false;
        }

        var separator = value.IndexOf(';');
        var mediaType = (separator < 0 ? value : value[..separator]).Trim();

        SoapVersion version;
        if (mediaType.Equals(_soap11MediaType, StringComparison.OrdinalIgnoreCase))
        {
            version = SoapVersion.Soap11;
        }
        else if (mediaType.Equals(_soap12MediaType, StringComparison.OrdinalIgnoreCase))
        {
            version = SoapVersion.Soap12;
        }
        else
        {
            return false;
        }

        var actions = new List<string>();
        if (separator >= 0 && !TryReadParameters(value, separator, actions))
        {
            return false;
        }

        result = new SoapContentType(version, actions.ToArray());
        return true;
    }

    // At the start of each pass, position is at a ';' or at the end of the text.
    private static bool TryReadParameters(string text, int position, List<string> actions)
    {
        while (position < text.Length)
        {
            position = SkipSpaces(text, position + 1);
            if (position == text.Length || text[position] == ';')
            {
                continue;
            }

            var nameStart = position;
            while (position < text.Length && text[position] != '=' && text[position] != ';')
            {
                position++;
            }

            if (position == text.Length || text[position] != '=')
            {
                return false;
            }

            var name = text[nameStart..position].Trim();
            if (name.Length == 0)
            {
                return false;
            }

            position = SkipSpaces(text, position + 1);
            string parameterValue;
            if (position < text.Length && text[position] == '"')
            {
                if (!TryReadQuoted(text, ref position, out parameterValue))
                {
                    return false;
                }

                position = SkipSpaces(text, position);
                if (position < text.Length && text[position] != ';')
                {
                    return false;
                }
            }
            else
            {
                var valueStart = position;
                while (position < text.Length && text[position] != ';')
                {
                    position++;
                }

                parameterValue = text[valueStart..position].Trim();
            }

            // RFC 2231 extended names (action*=..., action*0=...) could carry an action that is never checked.
            if (name.Contains('*', StringComparison.Ordinal))
            {
                return false;
            }

            if (name.Equals("type", StringComparison.OrdinalIgnoreCase)
                && parameterValue.Trim().Equals(_xopMediaType, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (name.Equals("action", StringComparison.OrdinalIgnoreCase))
            {
                actions.Add(parameterValue);
            }
        }

        return true;
    }

    // position starts at the opening quote and ends just after the closing one.
    private static bool TryReadQuoted(string text, ref int position, out string value)
    {
        value = string.Empty;
        var builder = new StringBuilder();
        position++;
        while (position < text.Length)
        {
            var c = text[position];
            if (c == '"')
            {
                position++;
                value = builder.ToString();
                return true;
            }

            if (c == '\\')
            {
                if (position + 1 == text.Length)
                {
                    return false;
                }

                builder.Append(text[position + 1]);
                position += 2;
            }
            else
            {
                builder.Append(c);
                position++;
            }
        }

        return false;
    }

    private static int SkipSpaces(string text, int position)
    {
        while (position < text.Length && text[position] is ' ' or '\t')
        {
            position++;
        }

        return position;
    }
}
