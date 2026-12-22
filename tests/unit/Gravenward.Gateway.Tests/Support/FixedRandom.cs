namespace Gravenward.Gateway.Tests.Support;

internal sealed class FixedRandom : Random
{
    private readonly double _value;

    public FixedRandom(double value)
    {
        _value = value;
    }

    public override double NextDouble() => _value;
}
