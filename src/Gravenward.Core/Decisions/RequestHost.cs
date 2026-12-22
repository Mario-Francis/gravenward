using System.Net;
using System.Net.Sockets;
using Gravenward.Core.Policy;

namespace Gravenward.Core.Decisions;

// Section 6.2 host rule: remove the port, then one trailing dot. A null result is 400 invalid_host.
internal static class RequestHost
{
    public static string? Normalize(string? host)
    {
        if (string.IsNullOrEmpty(host))
        {
            return null;
        }

        if (host[0] == '[')
        {
            var close = host.IndexOf(']');
            if (close < 0 || !IsPortOrNothing(host.AsSpan(close + 1)))
            {
                return null;
            }

            var literal = host[1..close];
            return IPAddress.TryParse(literal, out var address) && address.AddressFamily == AddressFamily.InterNetworkV6
                ? host[..(close + 1)].ToLowerInvariant()
                : null;
        }

        // An unbracketed IPv6 address has more than one colon and fails the port check.
        var colon = host.IndexOf(':');
        var name = colon < 0 ? host : host[..colon];
        if (colon >= 0 && !IsPortOrNothing(host.AsSpan(colon)))
        {
            return null;
        }

        if (name.EndsWith('.'))
        {
            name = name[..^1];
        }

        // Same name rules as match.host at load, so every valid route host is also a valid request host.
        return PolicyText.CheckHost(name) is null ? name.ToLowerInvariant() : null;
    }

    private static bool IsPortOrNothing(ReadOnlySpan<char> rest)
    {
        if (rest.IsEmpty)
        {
            return true;
        }

        if (rest[0] != ':' || rest.Length > 6)
        {
            return false;
        }

        foreach (var c in rest[1..])
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }

        return true;
    }
}
