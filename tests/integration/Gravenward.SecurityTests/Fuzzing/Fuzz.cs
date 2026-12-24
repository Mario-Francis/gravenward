using System.Globalization;
using System.Text;
using Xunit.Sdk;

namespace Gravenward.SecurityTests.Fuzzing;

/// <summary>
/// Seeded fuzzing with no package (TST-6, Should). Each iteration draws from a <see cref="Random"/> seeded from the
/// run's seed, the property's name and the iteration's number, so one failing input can be made again on its own. The
/// seed is <see cref="DefaultSeed"/> unless <c>GRAVENWARD_FUZZ_SEED</c> sets another, and
/// <c>GRAVENWARD_FUZZ_ITERATIONS</c> sets the iterations of every property but the one over the wire, whose requests
/// <c>GRAVENWARD_FUZZ_WIRE_REQUESTS</c> sets, up to <see cref="MaxWireRequests"/>. A failure names the property, the
/// seed, the iteration and the input with every character outside printable ASCII escaped, after trying smaller inputs
/// that still fail when the property offers a way to make them.
/// </summary>
internal static class Fuzz
{
    public const int DefaultSeed = 20_261_224;
    public const string SeedVariable = "GRAVENWARD_FUZZ_SEED";
    public const string IterationsVariable = "GRAVENWARD_FUZZ_ITERATIONS";
    public const string WireRequestsVariable = "GRAVENWARD_FUZZ_WIRE_REQUESTS";

    // Each request is a socket and a decision entry, so a large GRAVENWARD_FUZZ_ITERATIONS for the in-memory
    // properties does not also mean that many requests through the gateway.
    public const int MaxWireRequests = 2_000;

    private const int _maxShrinkSteps = 500;

    public static int Seed { get; } = ReadPositive(SeedVariable, allowZero: true) ?? DefaultSeed;

    public static int Iterations(int defaultIterations) =>
        ReadPositive(IterationsVariable, allowZero: false) ?? defaultIterations;

    /// <summary>The requests of the property over the wire.</summary>
    public static int WireRequests(int defaultRequests)
    {
        var requests = ReadPositive(WireRequestsVariable, allowZero: false) ?? defaultRequests;
        return requests <= MaxWireRequests
            ? requests
            : throw new InvalidOperationException(
                $"{WireRequestsVariable} is {requests}; at most {MaxWireRequests} requests are sent.");
    }

    public static Task CheckAsync<T>(
        string property,
        int defaultIterations,
        Func<Random, T> generate,
        Func<T, string> describe,
        Action<T> check,
        Func<T, IEnumerable<T>>? shrink = null) =>
        CheckAsync(
            property,
            defaultIterations,
            generate,
            describe,
            input =>
            {
                check(input);
                return Task.CompletedTask;
            },
            shrink);

    public static async Task CheckAsync<T>(
        string property,
        int defaultIterations,
        Func<Random, T> generate,
        Func<T, string> describe,
        Func<T, Task> check,
        Func<T, IEnumerable<T>>? shrink = null)
    {
        var iterations = Iterations(defaultIterations);
        for (var iteration = 0; iteration < iterations; iteration++)
        {
            var input = generate(RandomFor(property, iteration));
            var failure = await FailureAsync(check, input);
            if (failure is null)
            {
                continue;
            }

            var (smallest, smallestFailure, shrunk) = shrink is null
                ? (input, failure, false)
                : await ShrinkAsync(check, shrink, input, failure);
            throw Failure(property, iteration, describe(input), shrunk ? describe(smallest) : null, smallestFailure);
        }
    }

    /// <summary>The generator of one iteration, for a property that checks its inputs together at the end.</summary>
    public static Random RandomFor(string property, int iteration) => new(IterationSeed(property, iteration));

    public static XunitException Failure(
        string property, int iteration, string input, string? smallestInput, Exception failure)
    {
        var message = new StringBuilder()
            .Append("Fuzz property '").Append(property).Append("' failed at ")
            .Append(CultureInfo.InvariantCulture, $"seed {Seed} ({SeedVariable}), iteration {iteration}.\n")
            .Append("Input: ").Append(input).Append('\n');
        if (smallestInput is not null)
        {
            message.Append("Smallest failing input found: ").Append(smallestInput).Append('\n');
        }

        return new XunitException(message.Append(failure.Message).ToString(), failure);
    }

    /// <summary>
    /// <paramref name="text"/> in quotes, with <c>\</c>, <c>"</c> and every character outside printable ASCII
    /// written as <c>\uXXXX</c>, so a failure message shows exactly what was sent.
    /// </summary>
    public static string Escape(string text)
    {
        var escaped = new StringBuilder(text.Length + 2).Append('"');
        foreach (var c in text)
        {
            if (c is >= ' ' and <= '~' and not '\\' and not '"')
            {
                escaped.Append(c);
            }
            else
            {
                escaped.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:X4}");
            }
        }

        return escaped.Append('"').ToString();
    }

    /// <summary>The bytes as hex, for inputs that are not text.</summary>
    public static string Escape(byte[] bytes) => Convert.ToHexString(bytes);

    /// <summary>Smaller strings to try: each half, then the text with one character removed.</summary>
    public static IEnumerable<string> ShrinkText(string text)
    {
        if (text.Length > 1)
        {
            yield return text[..(text.Length / 2)];
            yield return text[(text.Length / 2)..];
        }

        for (var i = 0; i < text.Length; i++)
        {
            yield return text.Remove(i, 1);
        }
    }

    // Any int: the seed, then the property's name (FNV-1a, as string.GetHashCode differs between runs), then the
    // iteration, mixed so neighbouring iterations do not get neighbouring seeds.
    private static int IterationSeed(string property, int iteration)
    {
        var hash = 2_166_136_261u;
        foreach (var c in property)
        {
            hash = (hash ^ c) * 16_777_619u;
        }

        var mixed = ((ulong)(uint)Seed << 32) ^ ((ulong)hash << 16) ^ (uint)iteration;
        mixed ^= mixed >> 33;
        mixed *= 0xFF51AFD7ED558CCDul;
        mixed ^= mixed >> 33;
        return (int)(uint)mixed;
    }

    private static async Task<Exception?> FailureAsync<T>(Func<T, Task> check, T input)
    {
        try
        {
            await check(input);
            return null;
        }
        catch (OperationCanceledException) when (TestContext.Current.CancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return ex;
        }
    }

    private static async Task<(T Input, Exception Failure, bool Shrunk)> ShrinkAsync<T>(
        Func<T, Task> check, Func<T, IEnumerable<T>> shrink, T input, Exception failure)
    {
        var steps = 0;
        var shrunk = false;
        var improved = true;
        while (improved && steps < _maxShrinkSteps)
        {
            improved = false;
            foreach (var candidate in shrink(input))
            {
                if (++steps > _maxShrinkSteps)
                {
                    break;
                }

                if (await FailureAsync(check, candidate) is { } candidateFailure)
                {
                    (input, failure) = (candidate, candidateFailure);
                    improved = true;
                    shrunk = true;
                    break;
                }
            }
        }

        return (input, failure, shrunk);
    }

    private static int? ReadPositive(string variable, bool allowZero)
    {
        var text = Environment.GetEnvironmentVariable(variable);
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        if (!int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value)
            || value < 0
            || (value == 0 && !allowZero))
        {
            throw new InvalidOperationException($"{variable} is not a whole number in range: '{text}'.");
        }

        return value;
    }
}
