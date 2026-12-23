using Gravenward.Audit.Canonical;
using static Gravenward.Audit.Tests.CanonicalTestHelpers;

namespace Gravenward.Audit.Tests;

// Section 7.3: Unicode noncharacters are accepted, a deliberate departure from strict I-JSON, so that caller-supplied
// text can never make the writer fail (AUD-9). The noncharacters vector covers more of them.
public sealed class NoncharacterTests
{
    [Fact]
    public void NoncharactersAreAcceptedAndWrittenRaw()
    {
        var input = Utf8("{\"\\ufdd0\":\"\\uFFFE\",\"raw\":\"\uFFFE\uFDD0\"}");

        Assert.True(CanonicalJson.TryParse(input, out var document, out var error), $"refused: {error}");
        using (document)
        {
            Assert.Equal(CanonicalJsonError.None, error);

            var canonical = CanonicalJson.Serialize(document.RootElement);

            // {"raw":"<U+FFFE><U+FDD0>","<U+FDD0>":"<U+FFFE>"}, with U+FFFE as EF BF BE and U+FDD0 as EF B7 90.
            Assert.Equal(Convert.FromHexString("7B22726177223A22EFBFBEEFB790222C22EFB790223A22EFBFBE227D"), canonical);
        }
    }
}
