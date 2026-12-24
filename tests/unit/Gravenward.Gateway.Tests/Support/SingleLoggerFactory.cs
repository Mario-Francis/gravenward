using Microsoft.Extensions.Logging;

namespace Gravenward.Gateway.Tests.Support;

/// <summary>A logger factory whose loggers, of every category, are the one logger given.</summary>
internal sealed class SingleLoggerFactory(ILogger logger) : ILoggerFactory
{
    public void AddProvider(ILoggerProvider provider)
    {
    }

    public ILogger CreateLogger(string categoryName) => logger;

    public void Dispose()
    {
    }
}
