using Gravenward.Gateway.Pipeline;

namespace Gravenward.Gateway.Forwarding;

/// <summary>
/// RTE-8, RTE-17: sending the request and receiving the response headers must finish within the route's timeout in total.
/// The forwarder reads responses with <see cref="HttpCompletionOption.ResponseHeadersRead"/>, so the inner send ends
/// when the headers arrive; a stalled body after that is the forwarder's activity timeout.
/// </summary>
internal sealed class UpstreamTimeoutHandler : DelegatingHandler
{
    private readonly TimeSpan _timeout;

    public UpstreamTimeoutHandler(HttpMessageHandler innerHandler, TimeSpan timeout)
        : base(innerHandler)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);
        _timeout = timeout;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        request.Options.TryGetValue(GatewayRequest.OptionsKey, out var gatewayRequest);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_timeout);
        HttpResponseMessage response;
        try
        {
            response = await base.SendAsync(request, deadline.Token);
        }
        catch (Exception ex) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            // Marked so the pipeline answers 504 whatever the forwarder makes of the cancellation.
            gatewayRequest?.MarkUpstreamTimedOut();
            throw new TaskCanceledException("The older system did not send response headers in time.", new TimeoutException(null, ex));
        }

        gatewayRequest?.MarkUpstreamHeadersReceived();
        return response;
    }
}
