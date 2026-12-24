using System.Buffers;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Primitives;

namespace Gravenward.Gateway.Pipeline;

/// <summary>The <c>X-Forwarded-*</c> values to send to the older system, and the audit log's <c>source_ip</c>.</summary>
internal sealed record ForwardedValues(string? For, string? Proto, string? Host, IPAddress? SourceIp);

/// <summary>RTE-6 and RTE-19.</summary>
internal static class ForwardedHeaders
{
    public const string ForHeader = "X-Forwarded-For";
    public const string ProtoHeader = "X-Forwarded-Proto";
    public const string HostHeader = "X-Forwarded-Host";

    /// <summary>
    /// Every name starting with this, with <c>_</c> and <c>.</c> read as <c>-</c>, is removed before the three are set.
    /// </summary>
    public const string Prefix = "X-Forwarded-";

    /// <summary>RFC 7239. Always removed, never sent.</summary>
    public const string ForwardedHeader = "Forwarded";

    /// <summary>RTE-6 (Draft 28): client IP headers of other proxies and CDNs, always removed, never sent.</summary>
    public static readonly IReadOnlyList<string> ClientIpHeaders =
        [ForwardedHeader, "X-Real-IP", "True-Client-IP", "X-Client-IP", "CF-Connecting-IP"];

    private const string _separator = ", ";

    private static readonly SearchValues<char> _ipv6Characters = SearchValues.Create("0123456789abcdefABCDEF:.");

    public static ForwardedValues Compute(HttpContext context, GatewaySettings settings)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(settings);

        var request = context.Request;
        var peer = context.Connection.RemoteIpAddress;
        return Compute(
            peer,
            peer is not null && settings.IsTrustedProxy(peer),
            request.Headers[ForHeader],
            request.Headers[ProtoHeader],
            request.Headers[HostHeader],
            request.Scheme,
            request.Headers.Host.ToString());
    }

    /// <summary>
    /// Only the directly connected peer is checked. A trusted peer's lines are combined and this hop's values appended;
    /// <c>source_ip</c> is then the last <c>X-Forwarded-For</c> entry as received, if it is a plain IP address. Any other
    /// peer's values are replaced.
    /// </summary>
    /// <param name="peer">The directly connected peer, or null when unknown (treated as untrusted).</param>
    public static ForwardedValues Compute(
        IPAddress? peer,
        bool peerIsTrusted,
        StringValues incomingFor,
        StringValues incomingProto,
        StringValues incomingHost,
        string scheme,
        string host)
    {
        var peerAddress = peer is null ? null : Unmap(peer);
        var hopFor = peerAddress?.ToString();
        var hopProto = string.IsNullOrEmpty(scheme) ? null : scheme;
        var hopHost = string.IsNullOrEmpty(host) ? null : host;

        if (!peerIsTrusted || peerAddress is null)
        {
            return new ForwardedValues(hopFor, hopProto, hopHost, peerAddress);
        }

        var receivedFor = Combine(incomingFor);
        var sourceIp = LastAddress(receivedFor) ?? peerAddress;
        return new ForwardedValues(
            Append(receivedFor, hopFor),
            Append(Combine(incomingProto), hopProto),
            Append(Combine(incomingHost), hopHost),
            sourceIp);
    }

    private static IPAddress Unmap(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static string? Combine(StringValues lines)
    {
        string? combined = null;
        foreach (var line in lines)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            combined = combined is null ? line.Trim() : combined + _separator + line.Trim();
        }

        return combined;
    }

    private static string? Append(string? received, string? hop)
    {
        if (hop is null)
        {
            return received;
        }

        return received is null ? hop : received + _separator + hop;
    }

    private static IPAddress? LastAddress(string? receivedFor)
    {
        if (receivedFor is null)
        {
            return null;
        }

        var comma = receivedFor.LastIndexOf(',');
        var last = (comma < 0 ? receivedFor : receivedFor[(comma + 1)..]).Trim();
        return TryParsePlainAddress(last, out var address) ? Unmap(address) : null;
    }

    // IPAddress.TryParse also takes brackets, ports, scope IDs and short or octal IPv4 forms such as 127.1, which would
    // let one entry read as another address; only plain literals are taken.
    private static bool TryParsePlainAddress(string text, out IPAddress address)
    {
        address = IPAddress.None;
        if (text.Length == 0 || !IPAddress.TryParse(text, out var parsed))
        {
            return false;
        }

        var plain = parsed.AddressFamily switch
        {
            AddressFamily.InterNetwork => string.Equals(text, parsed.ToString(), StringComparison.Ordinal),
            AddressFamily.InterNetworkV6 => text.AsSpan().IndexOfAnyExcept(_ipv6Characters) < 0,
            _ => false,
        };

        if (!plain)
        {
            return false;
        }

        address = parsed;
        return true;
    }
}
