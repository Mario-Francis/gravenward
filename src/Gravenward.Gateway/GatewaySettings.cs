using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Gravenward.Audit.Writing;
using OpenTelemetry.Exporter;

namespace Gravenward.Gateway;

/// <summary>Gateway settings from environment variables (section 8, OPS-1).</summary>
internal sealed class GatewaySettings
{
    public const string ClockSkewVariable = "GRAVENWARD_CLOCK_SKEW_S";
    public const string AllowHttpIssuersVariable = "GRAVENWARD_ALLOW_HTTP_ISSUERS";
    public const string ListenVariable = "GRAVENWARD_LISTEN";
    public const string HealthListenVariable = "GRAVENWARD_HEALTH_LISTEN";
    public const string TrustedProxiesVariable = "GRAVENWARD_TRUSTED_PROXIES";
    public const string AuditDirectoryVariable = "GRAVENWARD_AUDIT_DIR";
    public const string DefaultAuditDirectory = "/var/lib/gravenward/audit";
    public const string AuditRotateVariable = "GRAVENWARD_AUDIT_ROTATE_MB";
    public const string AnchorIntervalVariable = "GRAVENWARD_ANCHOR_INTERVAL_S";
    public const string OtlpEndpointVariable = "OTEL_EXPORTER_OTLP_ENDPOINT";
    public const string OtlpProtocolVariable = "OTEL_EXPORTER_OTLP_PROTOCOL";
    public const string SdkDisabledVariable = "OTEL_SDK_DISABLED";
    public const int DefaultAnchorIntervalSeconds = 300;
    public const int MaxAnchorIntervalSeconds = 300;
    public const int DefaultClockSkewSeconds = 120;
    public const int MaxClockSkewSeconds = 120;
    public const int DefaultListenPort = 8080;
    public const int DefaultHealthListenPort = 8081;

    private readonly IPNetwork[] _trustedProxies;

    public GatewaySettings(int clockSkewSeconds, bool allowHttpIssuers)
        : this(
            clockSkewSeconds,
            allowHttpIssuers,
            new IPEndPoint(IPAddress.Any, DefaultListenPort),
            new IPEndPoint(IPAddress.Any, DefaultHealthListenPort),
            [])
    {
    }

    public GatewaySettings(
        int clockSkewSeconds,
        bool allowHttpIssuers,
        IPEndPoint listen,
        IPEndPoint healthListen,
        IReadOnlyList<IPNetwork> trustedProxies,
        string? auditDirectory = null,
        int auditRotateMegabytes = AuditWriter.DefaultRotateMegabytes,
        int anchorIntervalSeconds = DefaultAnchorIntervalSeconds,
        Uri? otlpEndpoint = null,
        OtlpExportProtocol? otlpProtocol = null,
        bool sdkDisabled = false)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(clockSkewSeconds);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(clockSkewSeconds, MaxClockSkewSeconds);
        ArgumentNullException.ThrowIfNull(listen);
        ArgumentNullException.ThrowIfNull(healthListen);
        ArgumentNullException.ThrowIfNull(trustedProxies);
        ArgumentOutOfRangeException.ThrowIfZero(listen.Port);
        ArgumentOutOfRangeException.ThrowIfZero(healthListen.Port);
        ArgumentOutOfRangeException.ThrowIfLessThan(auditRotateMegabytes, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(auditRotateMegabytes, AuditWriter.MaxRotateMegabytes);
        ArgumentOutOfRangeException.ThrowIfLessThan(anchorIntervalSeconds, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(anchorIntervalSeconds, MaxAnchorIntervalSeconds);
        if (otlpEndpoint is not null && !IsOtlpEndpoint(otlpEndpoint))
        {
            throw new ArgumentException(
                "The OTLP endpoint must be an absolute http or https URL.", nameof(otlpEndpoint));
        }

        if (listen.Port == healthListen.Port)
        {
            throw new ArgumentException("The health endpoint needs a port of its own.", nameof(healthListen));
        }

        ClockSkewSeconds = clockSkewSeconds;
        AllowHttpIssuers = allowHttpIssuers;
        Listen = new IPEndPoint(listen.Address, listen.Port);
        HealthListen = new IPEndPoint(healthListen.Address, healthListen.Port);
        _trustedProxies = [.. trustedProxies];
        TrustedProxies = Array.AsReadOnly(_trustedProxies);
        AuditDirectory = Path.GetFullPath(auditDirectory ?? DefaultAuditDirectory);
        AuditRotateMegabytes = auditRotateMegabytes;
        AnchorIntervalSeconds = anchorIntervalSeconds;
        OtlpEndpoint = otlpEndpoint;
        OtlpProtocol = otlpProtocol;
        SdkDisabled = sdkDisabled;
    }

    /// <summary>IDN-3.</summary>
    public int ClockSkewSeconds { get; }

    public TimeSpan ClockSkew => TimeSpan.FromSeconds(ClockSkewSeconds);

    /// <summary>IDN-12. Recorded in <c>gateway_start</c>.</summary>
    public bool AllowHttpIssuers { get; }

    /// <summary>The main endpoint, where routes are served.</summary>
    public IPEndPoint Listen { get; }

    /// <summary>
    /// OPS-2. Its port always differs from <see cref="Listen"/>'s, because health requests are told apart by the local port.
    /// </summary>
    public IPEndPoint HealthListen { get; }

    /// <summary>RTE-6.</summary>
    public ReadOnlyCollection<IPNetwork> TrustedProxies { get; }

    /// <summary>AUD-6, AUD-13: the audit folder, as a full path.</summary>
    public string AuditDirectory { get; }

    /// <summary>AUD-7: the rotation size, in mebibytes of 1,048,576 bytes.</summary>
    public int AuditRotateMegabytes { get; }

    /// <summary>ANC-1: the most time between two anchors.</summary>
    public int AnchorIntervalSeconds { get; }

    public TimeSpan AnchorInterval => TimeSpan.FromSeconds(AnchorIntervalSeconds);

    /// <summary>
    /// ANC-3: where anchors are exported, the OTLP base URL; null when <c>OTEL_EXPORTER_OTLP_ENDPOINT</c> is not set,
    /// and anchoring is then off (TEL-4). Never logged: an endpoint URL can carry a key.
    /// </summary>
    public Uri? OtlpEndpoint { get; }

    /// <summary><c>OTEL_EXPORTER_OTLP_PROTOCOL</c>; null leaves the OpenTelemetry SDK's default (gRPC).</summary>
    public OtlpExportProtocol? OtlpProtocol { get; }

    /// <summary><c>OTEL_SDK_DISABLED</c>: all telemetry export off, even with an endpoint (TEL-4, section 8).</summary>
    public bool SdkDisabled { get; }

    /// <summary>
    /// Section 8: the one endpoint that anchors, traces, metrics and logs are exported to; null when export is off,
    /// because <see cref="OtlpEndpoint"/> is not set or <see cref="SdkDisabled"/> is true. Never logged.
    /// </summary>
    public Uri? ExportEndpoint => SdkDisabled ? null : OtlpEndpoint;

    /// <summary>Why export is off, naming the variable but never the endpoint; null when it is on.</summary>
    public string? ExportOffCause => SdkDisabled
        ? $"{SdkDisabledVariable} is true"
        : OtlpEndpoint is null ? $"{OtlpEndpointVariable} is not set" : null;

    /// <param name="getVariable">A variable's value by its exact name.</param>
    /// <param name="variableNames">
    /// The names of every variable that is set, so that <c>OTEL_SDK_DISABLED</c> is found whatever its case, as the
    /// OpenTelemetry SDK finds it; null to look it up by its exact name only.
    /// </param>
    /// <exception cref="GatewaySettingsException">A variable holds a value that is not allowed.</exception>
    public static GatewaySettings Read(Func<string, string?> getVariable, IEnumerable<string>? variableNames = null)
    {
        ArgumentNullException.ThrowIfNull(getVariable);

        var listen = ReadEndPoint(ListenVariable, getVariable(ListenVariable), DefaultListenPort);
        var healthListen = ReadEndPoint(HealthListenVariable, getVariable(HealthListenVariable), DefaultHealthListenPort);
        if (listen.Port == healthListen.Port)
        {
            throw new GatewaySettingsException(string.Create(
                CultureInfo.InvariantCulture,
                $"{ListenVariable} and {HealthListenVariable} must use different ports (both use {listen.Port})"));
        }

        return new GatewaySettings(
            ReadClockSkew(getVariable(ClockSkewVariable)),
            ReadAllowHttpIssuers(getVariable(AllowHttpIssuersVariable)),
            listen,
            healthListen,
            ReadTrustedProxies(getVariable(TrustedProxiesVariable)),
            ReadAuditDirectory(getVariable(AuditDirectoryVariable)),
            ReadAuditRotate(getVariable(AuditRotateVariable)),
            ReadAnchorInterval(getVariable(AnchorIntervalVariable)),
            ReadOtlpEndpoint(getVariable(OtlpEndpointVariable)),
            ReadOtlpProtocol(getVariable(OtlpProtocolVariable)),
            ReadSdkDisabled(getVariable, variableNames));
    }

    /// <summary>RTE-6. An IPv4-mapped IPv6 peer counts as its IPv4 address.</summary>
    public bool IsTrustedProxy(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        var mapped = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        foreach (var network in _trustedProxies)
        {
            if (network.Contains(mapped) || network.Contains(address))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool TryParseEndPoint(string value, [NotNullWhen(true)] out IPEndPoint? endPoint)
    {
        endPoint = null;

        // TryParse also accepts a missing port (as 0), unbracketed IPv6, and short or octal IPv4 forms such as 127.1.
        if (!IPEndPoint.TryParse(value, out var parsed) || parsed.Port == 0)
        {
            return false;
        }

        var canonical = parsed.AddressFamily == AddressFamily.InterNetwork
            ? string.Equals(value, parsed.ToString(), StringComparison.Ordinal)
            : value.StartsWith('[')
                && value.EndsWith(string.Create(CultureInfo.InvariantCulture, $"]:{parsed.Port}"), StringComparison.Ordinal);
        if (!canonical)
        {
            return false;
        }

        endPoint = parsed;
        return true;
    }

    internal static bool TryParseProxy(string entry, out IPNetwork network)
    {
        network = default;
        var slash = entry.IndexOf('/', StringComparison.Ordinal);
        var addressText = slash < 0 ? entry : entry[..slash];

        // As for endpoints, short and octal IPv4 forms are refused rather than read as another address. A network cannot
        // hold an IPv6 scope ID.
        if (!IPAddress.TryParse(addressText, out var address)
            || (address.AddressFamily == AddressFamily.InterNetwork
                && !string.Equals(addressText, address.ToString(), StringComparison.Ordinal))
            || (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0))
        {
            return false;
        }

        if (slash < 0)
        {
            network = new IPNetwork(address, address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);
            return true;
        }

        // IPNetwork.TryParse accepts an address with bits set past the prefix ("10.0.0.1/8"), which is
        // almost always a typo for a single address, so it is refused.
        if (!IPNetwork.TryParse(entry, out network))
        {
            return false;
        }

        return address.Equals(network.BaseAddress);
    }

    // The SDK reads OTEL_SDK_DISABLED through its configuration, whose keys ignore case, so a variable of that name in
    // any case counts here too: the gateway's export is off exactly when the SDK's is. Spellings that disagree stop
    // startup, rather than leave export on or off by whichever one the SDK happens to read last.
    private static bool ReadSdkDisabled(Func<string, string?> getVariable, IEnumerable<string>? variableNames)
    {
        var names = new SortedSet<string>(StringComparer.Ordinal) { SdkDisabledVariable };
        if (variableNames is not null)
        {
            names.UnionWith(variableNames.Where(
                name => string.Equals(name, SdkDisabledVariable, StringComparison.OrdinalIgnoreCase)));
        }

        bool? disabled = null;
        foreach (var name in names)
        {
            if (ParseSdkDisabled(name, getVariable(name)) is not { } value)
            {
                continue;
            }

            if (disabled is { } other && other != value)
            {
                throw new GatewaySettingsException(
                    $"{SdkDisabledVariable} is set more than once, in names that differ only in case, to different "
                    + "values");
            }

            disabled = value;
        }

        return disabled ?? false;
    }

    // As GRAVENWARD_ALLOW_HTTP_ISSUERS: unset is false, and a value that is neither true nor false stops startup rather
    // than leaving export on or off by a guess. Null when unset.
    private static bool? ParseSdkDisabled(string name, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (string.Equals(value, "true", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(value, "false", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        throw new GatewaySettingsException($"{name} must be true or false (got '{value}')");
    }

    private static int ReadClockSkew(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return DefaultClockSkewSeconds;
        }

        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) || seconds > MaxClockSkewSeconds)
        {
            throw new GatewaySettingsException(string.Create(
                CultureInfo.InvariantCulture,
                $"{ClockSkewVariable} must be a whole number of seconds from 0 to {MaxClockSkewSeconds} (got '{value}')"));
        }

        return seconds;
    }

    private static bool ReadAllowHttpIssuers(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        if (string.Equals(value, "true", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (string.Equals(value, "false", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        throw new GatewaySettingsException($"{AllowHttpIssuersVariable} must be true or false (got '{value}')");
    }

    // Any path is accepted; a relative one is resolved against the working folder. Whitespace at either end is refused
    // rather than trimmed or kept: it is almost always a quoting slip, and kept it would name another folder.
    private static string ReadAuditDirectory(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return DefaultAuditDirectory;
        }

        if (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1]))
        {
            throw new GatewaySettingsException($"{AuditDirectoryVariable} must not start or end with whitespace (got '{value}')");
        }

        try
        {
            return Path.GetFullPath(value);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new GatewaySettingsException($"{AuditDirectoryVariable} must be a folder path (got '{value}')", ex);
        }
    }

    // Section 8 calls the unit MB; it is a mebibyte, as for the body limits (T03).
    private static int ReadAuditRotate(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return AuditWriter.DefaultRotateMegabytes;
        }

        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var megabytes)
            || megabytes < 1
            || megabytes > AuditWriter.MaxRotateMegabytes)
        {
            throw new GatewaySettingsException(string.Create(
                CultureInfo.InvariantCulture,
                $"{AuditRotateVariable} must be a whole number of mebibytes (1,048,576 bytes each) from 1 to {AuditWriter.MaxRotateMegabytes} (got '{value}')"));
        }

        return megabytes;
    }

    private static int ReadAnchorInterval(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return DefaultAnchorIntervalSeconds;
        }

        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
            || seconds < 1
            || seconds > MaxAnchorIntervalSeconds)
        {
            throw new GatewaySettingsException(string.Create(
                CultureInfo.InvariantCulture,
                $"{AnchorIntervalVariable} must be a whole number of seconds from 1 to {MaxAnchorIntervalSeconds} "
                + $"(got '{value}')"));
        }

        return seconds;
    }

    // The value is not repeated in the message: an endpoint URL can carry a key in its query or user info.
    private static Uri? ReadOtlpEndpoint(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (char.IsWhiteSpace(value[0])
            || char.IsWhiteSpace(value[^1])
            || !Uri.TryCreate(value, UriKind.Absolute, out var endpoint)
            || !IsOtlpEndpoint(endpoint))
        {
            throw new GatewaySettingsException(
                $"{OtlpEndpointVariable} must be an absolute http:// or https:// URL, such as http://localhost:4317");
        }

        return endpoint;
    }

    private static bool IsOtlpEndpoint(Uri endpoint) =>
        endpoint.IsAbsoluteUri
        && endpoint.Scheme is "http" or "https"
        && endpoint.Host.Length > 0;

    // The values of the OpenTelemetry specification that the .NET exporter supports; http/json is not one.
    private static OtlpExportProtocol? ReadOtlpProtocol(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        if (string.Equals(value, "grpc", StringComparison.OrdinalIgnoreCase))
        {
            return OtlpExportProtocol.Grpc;
        }

        if (string.Equals(value, "http/protobuf", StringComparison.OrdinalIgnoreCase))
        {
            return OtlpExportProtocol.HttpProtobuf;
        }

        throw new GatewaySettingsException($"{OtlpProtocolVariable} must be grpc or http/protobuf (got '{value}')");
    }

    private static IPEndPoint ReadEndPoint(string variable, string? value, int defaultPort)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return new IPEndPoint(IPAddress.Any, defaultPort);
        }

        if (!TryParseEndPoint(value, out var endPoint))
        {
            throw new GatewaySettingsException(
                $"{variable} must be an IPv4 address and port (a.b.c.d:port) or an IPv6 address in brackets and port "
                + $"([address]:port), with a port from 1 to 65535 (got '{value}')");
        }

        return endPoint;
    }

    private static IPNetwork[] ReadTrustedProxies(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return [];
        }

        var entries = value.Split(',');
        var networks = new IPNetwork[entries.Length];
        for (var i = 0; i < entries.Length; i++)
        {
            var entry = entries[i].Trim();
            if (entry.Length == 0)
            {
                throw new GatewaySettingsException($"{TrustedProxiesVariable} has an empty entry between commas (got '{value}')");
            }

            if (!TryParseProxy(entry, out networks[i]))
            {
                throw new GatewaySettingsException(
                    $"{TrustedProxiesVariable} entries must be IP addresses or CIDR ranges such as 10.0.0.0/8 (got '{entry}')");
            }
        }

        return networks;
    }
}
