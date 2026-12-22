using System.Globalization;
using Gravenward.Cli;
using Gravenward.Core;

namespace Gravenward.Gateway.Tests.Versioning;

// T08: OPS-5 `gravenward --version` and the gateway's `--version` print the same line.
public sealed class VersionOutputTests
{
    private static readonly string[] _versionArgs = ["--version"];
    private static readonly string[] _versionAndMore = ["--version", "--verbose"];
    private static readonly string[] _noArgs = [];

    [Fact]
    public void CliAndGatewayPrintTheSameLine()
    {
        using var cliOut = new StringWriter(CultureInfo.InvariantCulture);
        using var cliErr = new StringWriter(CultureInfo.InvariantCulture);
        using var gatewayOut = new StringWriter(CultureInfo.InvariantCulture);

        var cliExit = CliApp.Run(_versionArgs, cliOut, cliErr);
        var printed = GatewayVersion.TryPrint(_versionArgs, gatewayOut);

        Assert.Equal(0, cliExit);
        Assert.True(printed);
        Assert.Equal(BuildInfo.VersionLine + Environment.NewLine, cliOut.ToString());
        Assert.Equal(cliOut.ToString(), gatewayOut.ToString());
        Assert.Empty(cliErr.ToString());
    }

    [Fact]
    public void GatewayStartsNormallyWithoutTheFlag()
    {
        using var output = new StringWriter(CultureInfo.InvariantCulture);

        Assert.False(GatewayVersion.TryPrint(_noArgs, output));
        Assert.False(GatewayVersion.TryPrint(_versionAndMore, output));
        Assert.Empty(output.ToString());
    }

    [Fact]
    public void CliWithoutACommandIsAUsageError()
    {
        foreach (var args in new[] { _noArgs, _versionAndMore })
        {
            using var stdout = new StringWriter(CultureInfo.InvariantCulture);
            using var stderr = new StringWriter(CultureInfo.InvariantCulture);

            Assert.Equal(2, CliApp.Run(args, stdout, stderr));
            Assert.Empty(stdout.ToString());
            Assert.Equal("gravenward: no commands are available yet." + Environment.NewLine, stderr.ToString());
        }
    }
}
