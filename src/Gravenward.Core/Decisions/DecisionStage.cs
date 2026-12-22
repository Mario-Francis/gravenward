namespace Gravenward.Core.Decisions;

// Fault injection points for the NFR-2 tests.
internal enum DecisionStage
{
    Route,
    Path,
    Soap,
    Public,
    Authenticate,
    Rules,
}
