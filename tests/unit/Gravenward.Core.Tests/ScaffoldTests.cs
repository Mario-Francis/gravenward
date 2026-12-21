namespace Gravenward.Core.Tests;

// Placeholder so the test run has one test (the test platform fails a run with zero tests).
// Remove when T03 adds the first real tests.
public sealed class ScaffoldTests
{
    [Fact]
    public void TestProjectRuns() => Assert.NotNull(typeof(ScaffoldTests).Assembly.GetName().Name);
}
