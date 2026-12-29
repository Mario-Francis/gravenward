using System.Net;
using OpenTelemetry.Exporter;

namespace Gravenward.Gateway.Tests.Settings;

// T07: section 8 settings read by token validation (IDN-3, IDN-12). T08: listen addresses (OPS-2) and trusted proxies (RTE-6).
// T11: the audit folder. T12: the rotation size (AUD-7). T15: the anchor interval (ANC-1) and the OTLP endpoint and
// protocol (ANC-3).
public sealed class GatewaySettingsTests
{
    private const string _endPointRule =
        "must be an IPv4 address and port (a.b.c.d:port) or an IPv6 address in brackets and port ([address]:port), "
        + "with a port from 1 to 65535";

    [Fact]
    public void DefaultsApplyWhenNothingIsSet()
    {
        var settings = GatewaySettings.Read(_ => null);

        Assert.Equal(120, settings.ClockSkewSeconds);
        Assert.Equal(TimeSpan.FromMinutes(2), settings.ClockSkew);
        Assert.False(settings.AllowHttpIssuers);
        Assert.Equal("0.0.0.0:8080", settings.Listen.ToString());
        Assert.Equal("0.0.0.0:8081", settings.HealthListen.ToString());
        Assert.Empty(settings.TrustedProxies);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void BlankValuesUseTheDefaults(string value)
    {
        var settings = GatewaySettings.Read(_ => value);

        Assert.Equal(120, settings.ClockSkewSeconds);
        Assert.False(settings.AllowHttpIssuers);
        Assert.Equal("0.0.0.0:8080", settings.Listen.ToString());
        Assert.Equal("0.0.0.0:8081", settings.HealthListen.ToString());
        Assert.Empty(settings.TrustedProxies);
    }

    [Theory]
    [InlineData("0", 0)]
    [InlineData("1", 1)]
    [InlineData("60", 60)]
    [InlineData("120", 120)]
    public void ClockSkewFrom0To120IsAccepted(string value, int expected)
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.ClockSkewVariable, value));

        Assert.Equal(expected, settings.ClockSkewSeconds);
    }

    [Theory]
    [InlineData("-1")]
    [InlineData("121")]
    [InlineData("abc")]
    [InlineData("1.5")]
    [InlineData("+5")]
    [InlineData(" 5")]
    [InlineData("99999999999")]
    public void OtherClockSkewValuesStopStartup(string value)
    {
        var ex = Assert.Throws<GatewaySettingsException>(() => GatewaySettings.Read(Only(GatewaySettings.ClockSkewVariable, value)));

        Assert.Equal($"GRAVENWARD_CLOCK_SKEW_S must be a whole number of seconds from 0 to 120 (got '{value}')", ex.Message);
    }

    [Theory]
    [InlineData("true", true)]
    [InlineData("TRUE", true)]
    [InlineData("True", true)]
    [InlineData("false", false)]
    [InlineData("FALSE", false)]
    public void AllowHttpIssuersAcceptsTrueOrFalse(string value, bool expected)
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.AllowHttpIssuersVariable, value));

        Assert.Equal(expected, settings.AllowHttpIssuers);
    }

    [Theory]
    [InlineData("yes")]
    [InlineData("1")]
    [InlineData("on")]
    [InlineData("true!")]
    public void OtherAllowHttpIssuersValuesStopStartup(string value)
    {
        var ex = Assert.Throws<GatewaySettingsException>(
            () => GatewaySettings.Read(Only(GatewaySettings.AllowHttpIssuersVariable, value)));

        Assert.Equal($"GRAVENWARD_ALLOW_HTTP_ISSUERS must be true or false (got '{value}')", ex.Message);
    }

    [Theory]
    [InlineData("127.0.0.1:18080", "127.0.0.1:18080")]
    [InlineData("0.0.0.0:1", "0.0.0.0:1")]
    [InlineData("10.1.2.3:65535", "10.1.2.3:65535")]
    [InlineData("[::1]:9000", "[::1]:9000")]
    [InlineData("[::]:9000", "[::]:9000")]
    [InlineData("[0:0:0:0:0:0:0:1]:9000", "[::1]:9000")]
    public void ListenAddressesAreParsed(string value, string expected)
    {
        var listen = GatewaySettings.Read(Only(GatewaySettings.ListenVariable, value));
        var health = GatewaySettings.Read(Only(GatewaySettings.HealthListenVariable, value));

        Assert.Equal(expected, listen.Listen.ToString());
        Assert.Equal(expected, health.HealthListen.ToString());
    }

    [Theory]
    [InlineData("8080")]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.1:")]
    [InlineData("127.0.0.1:0")]
    [InlineData("127.0.0.1:65536")]
    [InlineData("127.0.0.1:-1")]
    [InlineData("127.0.0.1:080")]
    [InlineData("127.0.0.1:http")]
    [InlineData("127.1:8080")]
    [InlineData("010.0.0.1:8080")]
    [InlineData(" 127.0.0.1:8080")]
    [InlineData("localhost:8080")]
    [InlineData("http://127.0.0.1:8080")]
    [InlineData("::1:8080")]
    [InlineData("[::1]")]
    [InlineData("[::1]:0")]
    [InlineData("[::1]:08080")]
    public void OtherListenAddressesStopStartup(string value)
    {
        foreach (var variable in new[] { GatewaySettings.ListenVariable, GatewaySettings.HealthListenVariable })
        {
            var ex = Assert.Throws<GatewaySettingsException>(() => GatewaySettings.Read(Only(variable, value)));

            Assert.Equal($"{variable} {_endPointRule} (got '{value}')", ex.Message);
        }
    }

    [Theory]
    [InlineData("127.0.0.1:9000", "0.0.0.0:9000", "9000")]
    [InlineData("127.0.0.1:9000", "127.0.0.1:9000", "9000")]
    [InlineData(null, "127.0.0.1:8080", "8080")]
    [InlineData("[::1]:8081", null, "8081")]
    public void ListenAndHealthListenNeedDifferentPorts(string? listen, string? health, string port)
    {
        var ex = Assert.Throws<GatewaySettingsException>(() => GatewaySettings.Read(Vars(
            (GatewaySettings.ListenVariable, listen),
            (GatewaySettings.HealthListenVariable, health))));

        Assert.Equal($"GRAVENWARD_LISTEN and GRAVENWARD_HEALTH_LISTEN must use different ports (both use {port})", ex.Message);
    }

    [Fact]
    public void ListenAndHealthListenAreSetTogether()
    {
        var settings = GatewaySettings.Read(Vars(
            (GatewaySettings.ListenVariable, "127.0.0.1:18080"),
            (GatewaySettings.HealthListenVariable, "127.0.0.1:18081")));

        Assert.Equal("127.0.0.1:18080", settings.Listen.ToString());
        Assert.Equal("127.0.0.1:18081", settings.HealthListen.ToString());
    }

    [Fact]
    public void ConstructorRefusesSharedOrZeroPorts()
    {
        var same = new IPEndPoint(IPAddress.Loopback, 9000);
        var zero = new IPEndPoint(IPAddress.Loopback, 0);

        Assert.Throws<ArgumentException>(() => new GatewaySettings(120, false, same, new IPEndPoint(IPAddress.Any, 9000), []));
        Assert.Throws<ArgumentOutOfRangeException>(() => new GatewaySettings(120, false, zero, same, []));
        Assert.Throws<ArgumentOutOfRangeException>(() => new GatewaySettings(120, false, same, zero, []));
    }

    [Fact]
    public void TrustedProxiesTakeRangesAndSingleAddresses()
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.TrustedProxiesVariable, "10.0.0.0/8, 192.168.1.5,fd00::/8 , 2001:db8::1"));

        Assert.Equal("10.0.0.0/8,192.168.1.5/32,fd00::/8,2001:db8::1/128", string.Join(",", settings.TrustedProxies));
    }

    [Theory]
    [InlineData("10.1.2.3", true)]
    [InlineData("10.255.255.255", true)]
    [InlineData("11.0.0.1", false)]
    [InlineData("192.168.1.5", true)]
    [InlineData("192.168.1.6", false)]
    [InlineData("fd00::1", true)]
    [InlineData("fe80::1", false)]
    [InlineData("2001:db8::1", true)]
    [InlineData("2001:db8::2", false)]
    [InlineData("::ffff:10.0.0.7", true)]
    [InlineData("::ffff:192.168.1.5", true)]
    [InlineData("::ffff:192.168.1.6", false)]
    public void TrustedProxyCheck(string peer, bool expected)
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.TrustedProxiesVariable, "10.0.0.0/8, 192.168.1.5, fd00::/8, 2001:db8::1"));

        Assert.Equal(expected, settings.IsTrustedProxy(IPAddress.Parse(peer)));
    }

    // The value deploy/azure/modules/gateway.bicep sets with the template's default subnet.
    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("::1", true)]
    [InlineData("10.0.0.4", true)]
    [InlineData("127.0.0.2", false)]
    [InlineData("10.0.0.32", false)]
    public void AzureTemplateTrustedProxiesTrustTheSubnetAndLoopback(string peer, bool expected)
    {
        var settings = GatewaySettings.Read(
            Only(GatewaySettings.TrustedProxiesVariable, "10.0.0.0/27,127.0.0.1/32,::1/128"));

        Assert.Equal(expected, settings.IsTrustedProxy(IPAddress.Parse(peer)));
    }

    [Fact]
    public void NoTrustedProxiesTrustsNoPeer()
    {
        var settings = GatewaySettings.Read(_ => null);

        Assert.False(settings.IsTrustedProxy(IPAddress.Loopback));
        Assert.False(settings.IsTrustedProxy(IPAddress.IPv6Loopback));
    }

    [Theory]
    [InlineData("10.0.0.1/8")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/")]
    [InlineData("10.0.0.0/8/8")]
    [InlineData("/8")]
    [InlineData("fd00::/129")]
    [InlineData("fd00::1/8")]
    [InlineData("127.1")]
    [InlineData("010.0.0.1")]
    [InlineData("proxy.example.test")]
    [InlineData("fe80::1%2")]
    public void OtherTrustedProxyEntriesStopStartup(string entry)
    {
        var ex = Assert.Throws<GatewaySettingsException>(
            () => GatewaySettings.Read(Only(GatewaySettings.TrustedProxiesVariable, "192.168.1.5, " + entry)));

        Assert.Equal(
            $"GRAVENWARD_TRUSTED_PROXIES entries must be IP addresses or CIDR ranges such as 10.0.0.0/8 (got '{entry}')", ex.Message);
    }

    [Theory]
    [InlineData("10.0.0.0/8,,192.168.1.5")]
    [InlineData("10.0.0.0/8, ,192.168.1.5")]
    [InlineData("10.0.0.0/8,")]
    [InlineData(",10.0.0.0/8")]
    public void BlankTrustedProxyEntriesStopStartup(string value)
    {
        var ex = Assert.Throws<GatewaySettingsException>(() => GatewaySettings.Read(Only(GatewaySettings.TrustedProxiesVariable, value)));

        Assert.Equal($"GRAVENWARD_TRUSTED_PROXIES has an empty entry between commas (got '{value}')", ex.Message);
    }

    [Fact]
    public void AuditDirectoryDefaultsToVarLibGravenward()
    {
        var expected = Path.GetFullPath("/var/lib/gravenward/audit");

        Assert.Equal(expected, GatewaySettings.Read(_ => null).AuditDirectory);
        Assert.Equal(expected, GatewaySettings.Read(_ => " ").AuditDirectory);
        Assert.Equal(expected, new GatewaySettings(120, allowHttpIssuers: false).AuditDirectory);
    }

    [Theory]
    [InlineData("/data/audit")]
    [InlineData("/data/with space/audit/")]
    [InlineData("relative/audit")]
    public void AuditDirectoryIsResolvedToAFullPath(string value)
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.AuditDirectoryVariable, value));

        Assert.Equal(Path.GetFullPath(value), settings.AuditDirectory);
        Assert.True(Path.IsPathFullyQualified(settings.AuditDirectory));
    }

    [Fact]
    public void AuditDirectoryThatIsNotAPathStopsStartup()
    {
        const string value = "/data/\0audit";

        var ex = Assert.Throws<GatewaySettingsException>(
            () => GatewaySettings.Read(Only(GatewaySettings.AuditDirectoryVariable, value)));

        Assert.Equal($"GRAVENWARD_AUDIT_DIR must be a folder path (got '{value}')", ex.Message);
    }

    // A space or tab at either end is almost always a quoting slip; trimmed or kept, it could name another folder.
    [Theory]
    [InlineData(" /data/audit")]
    [InlineData("/data/audit ")]
    [InlineData("\t/data/audit")]
    [InlineData("/data/audit\n")]
    [InlineData("/data/audit\r\n")]
    public void AuditDirectoryWithWhitespaceAtEitherEndStopsStartup(string value)
    {
        var ex = Assert.Throws<GatewaySettingsException>(
            () => GatewaySettings.Read(Only(GatewaySettings.AuditDirectoryVariable, value)));

        Assert.Equal($"GRAVENWARD_AUDIT_DIR must not start or end with whitespace (got '{value}')", ex.Message);
    }

    [Fact]
    public void AuditDirectoryMayHoldWhitespaceInside()
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.AuditDirectoryVariable, "/data/audit folder/x"));

        Assert.Equal(Path.GetFullPath("/data/audit folder/x"), settings.AuditDirectory);
    }

    [Fact]
    public void AuditRotationSizeDefaultsTo100Mebibytes()
    {
        Assert.Equal(100, GatewaySettings.Read(_ => null).AuditRotateMegabytes);
        Assert.Equal(100, GatewaySettings.Read(_ => " ").AuditRotateMegabytes);
        Assert.Equal(100, new GatewaySettings(120, allowHttpIssuers: false).AuditRotateMegabytes);
    }

    [Theory]
    [InlineData("1", 1)]
    [InlineData("100", 100)]
    [InlineData("10240", 10_240)]
    public void AuditRotationSizeFrom1To10240IsAccepted(string value, int expected)
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.AuditRotateVariable, value));

        Assert.Equal(expected, settings.AuditRotateMegabytes);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("10241")]
    [InlineData("-1")]
    [InlineData("+5")]
    [InlineData(" 5")]
    [InlineData("1.5")]
    [InlineData("100MB")]
    [InlineData("abc")]
    [InlineData("99999999999")]
    public void OtherAuditRotationSizesStopStartup(string value)
    {
        var ex = Assert.Throws<GatewaySettingsException>(
            () => GatewaySettings.Read(Only(GatewaySettings.AuditRotateVariable, value)));

        Assert.Equal(
            $"GRAVENWARD_AUDIT_ROTATE_MB must be a whole number of mebibytes (1,048,576 bytes each) from 1 to 10240 (got '{value}')",
            ex.Message);
    }

    [Fact]
    public void AnchorIntervalDefaultsTo300Seconds()
    {
        Assert.Equal(300, GatewaySettings.Read(_ => null).AnchorIntervalSeconds);
        Assert.Equal(TimeSpan.FromMinutes(5), GatewaySettings.Read(_ => " ").AnchorInterval);
        Assert.Equal(300, new GatewaySettings(120, allowHttpIssuers: false).AnchorIntervalSeconds);
    }

    [Theory]
    [InlineData("1", 1)]
    [InlineData("60", 60)]
    [InlineData("300", 300)]
    public void AnchorIntervalFrom1To300IsAccepted(string value, int expected)
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.AnchorIntervalVariable, value));

        Assert.Equal(expected, settings.AnchorIntervalSeconds);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("301")]
    [InlineData("-1")]
    [InlineData("+5")]
    [InlineData(" 5")]
    [InlineData("1.5")]
    [InlineData("5s")]
    [InlineData("abc")]
    [InlineData("99999999999")]
    public void OtherAnchorIntervalsStopStartup(string value)
    {
        var ex = Assert.Throws<GatewaySettingsException>(
            () => GatewaySettings.Read(Only(GatewaySettings.AnchorIntervalVariable, value)));

        Assert.Equal(
            $"GRAVENWARD_ANCHOR_INTERVAL_S must be a whole number of seconds from 1 to 300 (got '{value}')",
            ex.Message);
    }

    // TEL-4: export is off by default.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void NoOtlpEndpointLeavesAnchoringOff(string? value)
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.OtlpEndpointVariable, value!));

        Assert.Null(settings.OtlpEndpoint);
        Assert.Null(settings.OtlpProtocol);
    }

    [Theory]
    [InlineData("http://collector:4317")]
    [InlineData("https://otel.example.test:4318/base/")]
    [InlineData("http://[::1]:4317")]
    public void OtlpEndpointIsRead(string value)
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.OtlpEndpointVariable, value));

        Assert.Equal(new Uri(value), settings.OtlpEndpoint);
    }

    // The value is left out of the message: an endpoint can carry a key.
    [Theory]
    [InlineData("collector:4317")]
    [InlineData("ftp://collector:4317")]
    [InlineData("/v1/logs")]
    [InlineData("http://")]
    [InlineData(" http://collector:4317")]
    [InlineData("http://collector:4317 ")]
    public void OtherOtlpEndpointsStopStartup(string value)
    {
        var ex = Assert.Throws<GatewaySettingsException>(
            () => GatewaySettings.Read(Only(GatewaySettings.OtlpEndpointVariable, value)));

        Assert.Equal(
            "OTEL_EXPORTER_OTLP_ENDPOINT must be an absolute http:// or https:// URL, such as http://localhost:4317",
            ex.Message);
    }

    [Theory]
    [InlineData("grpc", OtlpExportProtocol.Grpc)]
    [InlineData("http/protobuf", OtlpExportProtocol.HttpProtobuf)]
    [InlineData("HTTP/PROTOBUF", OtlpExportProtocol.HttpProtobuf)]
    public void OtlpProtocolIsRead(string value, OtlpExportProtocol expected)
    {
        var settings = GatewaySettings.Read(Vars(
            (GatewaySettings.OtlpEndpointVariable, "http://collector:4318"),
            (GatewaySettings.OtlpProtocolVariable, value)));

        Assert.Equal(expected, settings.OtlpProtocol);
    }

    [Theory]
    [InlineData("http/json")]
    [InlineData("http")]
    [InlineData("grpc ")]
    public void OtherOtlpProtocolsStopStartup(string value)
    {
        var ex = Assert.Throws<GatewaySettingsException>(
            () => GatewaySettings.Read(Only(GatewaySettings.OtlpProtocolVariable, value)));

        Assert.Equal($"OTEL_EXPORTER_OTLP_PROTOCOL must be grpc or http/protobuf (got '{value}')", ex.Message);
    }

    // Section 8: OTEL_SDK_DISABLED is true or false in any case; unset is false.
    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData("false", false)]
    [InlineData("False", false)]
    [InlineData("true", true)]
    [InlineData("TRUE", true)]
    [InlineData("True", true)]
    public void SdkDisabledIsRead(string? value, bool expected)
    {
        var settings = GatewaySettings.Read(Only(GatewaySettings.SdkDisabledVariable, value!));

        Assert.Equal(expected, settings.SdkDisabled);
    }

    [Theory]
    [InlineData("yes")]
    [InlineData("1")]
    [InlineData("0")]
    [InlineData(" true")]
    [InlineData("disabled")]
    public void OtherSdkDisabledValuesStopStartup(string value)
    {
        var ex = Assert.Throws<GatewaySettingsException>(
            () => GatewaySettings.Read(Only(GatewaySettings.SdkDisabledVariable, value)));

        Assert.Equal($"OTEL_SDK_DISABLED must be true or false (got '{value}')", ex.Message);
    }

    // The SDK reads OTEL_SDK_DISABLED whatever its case, so the gateway does too: its export is off exactly when the
    // SDK's is.
    [Theory]
    [InlineData("otel_sdk_disabled", "true", true)]
    [InlineData("Otel_Sdk_Disabled", "TRUE", true)]
    [InlineData("otel_sdk_disabled", "false", false)]
    public void SdkDisabledIsReadWhateverTheCaseOfItsName(string name, string value, bool expected)
    {
        var settings = GatewaySettings.Read(Only(name, value), [name, "PATH"]);

        Assert.Equal(expected, settings.SdkDisabled);
    }

    [Fact]
    public void SdkDisabledSpellingsThatAgreeAreRead()
    {
        var settings = GatewaySettings.Read(
            Vars((GatewaySettings.SdkDisabledVariable, "true"), ("otel_sdk_disabled", "TRUE")),
            [GatewaySettings.SdkDisabledVariable, "otel_sdk_disabled"]);

        Assert.True(settings.SdkDisabled);
    }

    [Fact]
    public void SdkDisabledSpellingsThatDisagreeStopStartup()
    {
        var ex = Assert.Throws<GatewaySettingsException>(() => GatewaySettings.Read(
            Vars((GatewaySettings.SdkDisabledVariable, "false"), ("otel_sdk_disabled", "true")),
            [GatewaySettings.SdkDisabledVariable, "otel_sdk_disabled"]));

        Assert.Equal(
            "OTEL_SDK_DISABLED is set more than once, in names that differ only in case, to different values",
            ex.Message);
    }

    [Fact]
    public void OtherSdkDisabledValueIsNamedAsSpelt()
    {
        var ex = Assert.Throws<GatewaySettingsException>(
            () => GatewaySettings.Read(Only("otel_sdk_disabled", "yes"), ["otel_sdk_disabled"]));

        Assert.Equal("otel_sdk_disabled must be true or false (got 'yes')", ex.Message);
    }

    // TEL-4, section 8: no endpoint, or the SDK disabled, is export off, and the cause never names the endpoint.
    [Theory]
    [InlineData(null, null, null, "OTEL_EXPORTER_OTLP_ENDPOINT is not set")]
    [InlineData(null, "true", null, "OTEL_SDK_DISABLED is true")]
    [InlineData("http://collector:4317", "true", null, "OTEL_SDK_DISABLED is true")]
    [InlineData("http://collector:4317", "false", "http://collector:4317", null)]
    [InlineData("http://collector:4317", null, "http://collector:4317", null)]
    public void ExportIsOnOnlyWithAnEndpointAndTheSdkNotDisabled(
        string? endpoint, string? disabled, string? expected, string? cause)
    {
        var settings = GatewaySettings.Read(Vars(
            (GatewaySettings.OtlpEndpointVariable, endpoint),
            (GatewaySettings.SdkDisabledVariable, disabled)));

        Assert.Equal(expected is null ? null : new Uri(expected), settings.ExportEndpoint);
        Assert.Equal(cause, settings.ExportOffCause);
    }

    private static Func<string, string?> Only(string variable, string value) =>
        name => string.Equals(name, variable, StringComparison.Ordinal) ? value : null;

    private static Func<string, string?> Vars(params ReadOnlySpan<(string Name, string? Value)> values)
    {
        var map = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var (name, value) in values)
        {
            map[name] = value;
        }

        return name => map.GetValueOrDefault(name);
    }
}
