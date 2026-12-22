using Microsoft.AspNetCore.Http.Features;
using Microsoft.Net.Http.Headers;

namespace Gravenward.Gateway.Pipeline;

/// <summary>RTE-16 and section 3.2: WebSockets and other HTTP upgrades are refused before any other check.</summary>
internal static class UpgradeRequests
{
    private const string _protocolPseudoHeader = ":protocol";

    public static bool IsUpgrade(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var request = context.Request;
        return request.Headers.ContainsKey(HeaderNames.Upgrade)
            || HttpMethods.IsConnect(request.Method)
            || request.Headers.ContainsKey(_protocolPseudoHeader)
            || context.Features.Get<IHttpExtendedConnectFeature>()?.IsExtendedConnect == true
            || context.Features.Get<IHttpUpgradeFeature>()?.IsUpgradableRequest == true;
    }
}
