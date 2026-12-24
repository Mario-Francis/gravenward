# Security tests (TST-6)

Every TST-6 case has a stable ID, listed below with the tests that cover it. The IDs follow each requirement's test
column, then the other cases of its text; cases added later (Draft 28's underscore, override, client IP and lookalike
cases, and Draft 29's dot spellings and the other lookalikes of requirements section 6.4) get the next free number, so
no ID ever changes meaning. The catalogue in code is
`tests/integration/Gravenward.SecurityTests/SecurityCases.cs`; `CatalogueTests` fails when a case has no test, a test
names an unknown ID, a case or one of its tests is missing from this page, a row's requirement or case differs from the
catalogue, a row lists a test that is not tagged with its ID, or the Compose smoke table below differs from the tags in
`SecuritySmokeTests.cs`.

## How the tests work

The suite is `tests/integration/Gravenward.SecurityTests`, part of the solution, so CI's `dotnet test` runs it. Each
test class starts the real gateway (`GatewayHost.Build`) on real Kestrel with loopback ports, the in-memory identity
provider, an echo upstream that records every request it gets, and LegacyPermits. Every path is sent as raw bytes over a
socket, never through `HttpClient`'s `Uri`, and so are the header cases, so the gateway receives each target and header
line exactly as written.

- **A refused request** (token, path and SOAP cases) is checked whole: the status and the RTE-11 body with its reason,
  a `decision` entry in the audit log with `"decision":"deny"` and that reason and no `completion` entry, and no request
  at the upstream (its request count is the same before and after, and it never saw the request ID).
- **A positive control** goes with each: the policy denies the plain path that each alias stands for
  (`/api/records/admin/**`, `/api/records/a/admin/**`, `/api/records/administration/**`) and allows every other path on
  the route, so an alias that got past the path check would be allowed; the test also sends the plain path, which gets
  `explicit_deny`. A token attack is followed by the same claims signed properly, which are let through. A SOAP attack
  is followed by a well-formed `GetPermit` of the same SOAP version, which is forwarded, and a `DeletePermit`, which
  gets `explicit_deny` (the soap route denies `DeletePermit` and allows every other operation).
- **A header case** is an allowed request, so it is checked at the upstream: the header the caller forged or named is
  absent or replaced, and `X-Control`, which every request carries, arrives unchanged.

Kestrel refuses some raw targets itself, before the gateway sees them: a raw NUL byte, any raw byte above 0x7F (it
reads the target as ASCII), and `%00` (its path decoder refuses a decoded NUL). Its answer is a bare 400 with no request
ID and no RTE-11 body, and there is no decision entry, as AUD-1 counts decisions and there was none; the tests check
that, and that nothing was forwarded. A raw backslash and the other raw control bytes do reach the gateway, which
rejects them with `path_rejected`. Each raw form is also sent percent-encoded, which the gateway rejects (except `%00`).

To run one case's tests: `dotnet test --project tests/integration/Gravenward.SecurityTests --filter-trait "TST-6=P7-12"`
(each test carries the trait `TST-6=<id>`).

## Cases

The requirement's paths `/a/...` and `/admin...` are sent under the route's prefix, `/api/records`.

| ID | Requirement | Case | Tests |
|---|---|---|---|
| TOK-1 | IDN-4, IDN-10 | alg none, also None, NONE, signed and without kid: unsupported_algorithm | `TokenAttackTests.AlgNoneIsUnsupportedAlgorithm` |
| TOK-2 | IDN-4, IDN-10 | HS256 keyed with the public key (SPKI, PEM, JWK, n): unsupported_algorithm | `TokenAttackTests.Hs256KeyedWithThePublicKeyIsUnsupportedAlgorithm` |
| TOK-3 | IDN-3, IDN-10 | Expired token: expired_token | `TokenAttackTests.ExpiredTokenIsExpiredToken` |
| TOK-4 | IDN-3, IDN-10 | Wrong audience: wrong_audience | `TokenAttackTests.WrongAudienceIsWrongAudience` |
| TOK-5 | IDN-3, IDN-10 | No exp, also exp null: invalid_token | `TokenAttackTests.TokenWithoutExpIsInvalidToken` |
| HDR-1 | RTE-5 | Caller-supplied X-Gravenward-\* headers never reach the older system | `HeaderSpoofingTests.CallerGravenwardHeadersNeverReachTheOlderSystem` |
| HDR-2 | RTE-5, RTE-10 | A forged X-Gravenward-Request-Id is replaced by the gateway's | `HeaderSpoofingTests.ForgedRequestIdIsReplacedByTheGatewaysOwn` |
| HDR-3 | RTE-5 | X-Gravenward-\* in other letter cases | `HeaderSpoofingTests.GravenwardHeadersInOtherCasesNeverReachTheOlderSystem` |
| HDR-4 | RTE-13, IDN-7 | Forged identity headers on a public request: neither identity header is sent | `HeaderSpoofingTests.PublicRequestGetsNeitherIdentityHeaderEvenWhenForged` |
| HDR-5 | RTE-13 | Forged X-Gravenward-Subject with a token that has no sub: no subject header | `HeaderSpoofingTests.ForgedSubjectWithATokenWithoutSubIsNotSent` |
| HDR-6 | RTE-3 | Connection naming an identity header or X-Forwarded-For: the gateway's own stay | `HeaderSpoofingTests.ConnectionNamingTheGatewaysHeadersCannotRemoveOrForgeThem` |
| HDR-7 | RTE-6 | Spoofed X-Forwarded-For, -Proto and -Host from an untrusted peer are overwritten | `HeaderSpoofingTests.SpoofedForwardedHeadersFromAnUntrustedPeerAreOverwritten` |
| HDR-8 | RTE-19 | Trusted peer, malformed last X-Forwarded-For entry: the peer is source_ip | `TrustedPeerHeaderTests.MalformedLastEntryGivesThePeerAsSourceIp` |
| HDR-9 | RTE-6, RTE-19 | Forwarded is removed, from a trusted peer too | `HeaderSpoofingTests.ForwardedFromAnUntrustedPeerIsRemoved`<br>`TrustedPeerHeaderTests.ForwardedFromATrustedPeerIsRemoved` |
| HDR-10 | RTE-10 | A caller's X-Request-Id is ignored; the gateway's own is returned and recorded | `HeaderSpoofingTests.CallerRequestIdIsIgnored` |
| HDR-11 | RTE-12 | A caller's Host never reaches the older system, which gets its own | `HeaderSpoofingTests.CallerHostNeverReachesTheOlderSystem` |
| HDR-12 | RTE-4, IDN-7 | Authorization removed; kept with forward_token, but not for a public request | `HeaderSpoofingTests.AuthorizationReachesTheOlderSystemOnlyWhenForwardedForASignedInCaller` |
| HDR-13 | RTE-13 | CR, LF and other bytes in claims arrive percent-encoded, adding no header | `HeaderSpoofingTests.ClaimsCannotAddOrSplitAHeader` |
| HDR-14 | RTE-5 | Two X-Gravenward-Subject lines: neither reaches the older system | `HeaderSpoofingTests.TwoSubjectLinesNeverReachTheOlderSystem` |
| HDR-15 | RTE-5 (Draft 28) | Underscore spellings such as X_Gravenward_Subject, public and signed in | `HeaderSpoofingTests.UnderscoreGravenwardHeadersNeverReachTheOlderSystem` |
| HDR-16 | RTE-3 (Draft 28) | URL and method override headers removed; an overridden GET stays a GET | `HeaderSpoofingTests.UrlAndMethodOverrideHeadersNeverReachTheOlderSystem`<br>`HeaderSpoofingTests.GetWithAMethodOverrideReachesTheOlderSystemAsAPlainGet` |
| HDR-17 | RTE-6 (Draft 28) | X-Real-IP and other client IP headers, other X-Forwarded-\*, X_Forwarded_\* | `HeaderSpoofingTests.OtherClientIpHeadersNeverReachTheOlderSystem`<br>`TrustedPeerHeaderTests.UnderscoreAndOtherClientIpHeadersFromATrustedPeerAreRemovedNotRead` |
| HDR-18 | RTE-3, RTE-5, RTE-6 (Draft 29) | Dot spellings such as X.Gravenward.Subject, X.HTTP.Method.Override, X.Real.IP and X.Forwarded.For | `HeaderSpoofingTests.DotSpellingsOfRemovedHeadersNeverReachTheOlderSystem`<br>`TrustedPeerHeaderTests.DotForwardedHeadersFromATrustedPeerAreRemovedNotRead` |
| P7-01 | POL-7 | `/a/../admin` | `PathBypassTests.DotDotSegmentIsRejected` |
| P7-02 | POL-7 | `/a/%2e%2e/admin` | `PathBypassTests.EncodedDotDotSegmentIsRejected` |
| P7-03 | POL-7 | `/a/%252e%252e/admin` | `PathBypassTests.DoubleEncodedDotDotSegmentIsRejected` |
| P7-04 | POL-7 | `/a;x=1/admin` | `PathBypassTests.SemicolonIsRejected` |
| P7-05 | POL-7 | `/a\..\admin` | `PathBypassTests.EncodedBackslashIsRejected`<br>`RawTargetTests.RawBackslashIsRejectedByTheGateway` |
| P7-06 | POL-7 | `/a//admin` | `PathBypassTests.EmptySegmentIsRejected` |
| P7-07 | POL-7 | `/admin.` | `PathBypassTests.TrailingDotIsRejected` |
| P7-08 | POL-7 | `/admin%20` | `PathBypassTests.EncodedTrailingSpaceIsRejected` |
| P7-09 | POL-7 | `/admin%2e` | `PathBypassTests.EncodedTrailingDotIsRejected` |
| P7-10 | POL-7 | `/admin./x` | `PathBypassTests.TrailingDotBeforeAnotherSegmentIsRejected` |
| P7-11 | POL-7 | `/admin...` | `PathBypassTests.TrailingDotsAreRejected` |
| P7-12 | POL-7 | `/admin::$DATA` | `PathBypassTests.AlternateDataStreamIsRejected` |
| P7-13 | POL-7 (Should) | `/ADMINI~1` rejected | `PathBypassTests.ShortNameIsRejected` |
| P7-14 | POL-7 (Should) | `/ADMINI~1` allowed with allow_tilde_digit: true, and only that | `PathBypassTests.ShortNameIsAllowedOnlyOnARouteThatAllowsIt` |
| P7-15 | POL-7 | Control characters (%00, %01, %7F) | `PathBypassTests.ControlCharacterIsRejected`<br>`PathBypassTests.EncodedNullIsRefusedByKestrel`<br>`RawTargetTests.RawControlByteIsRejectedByTheGateway`<br>`RawTargetTests.RawNullIsRefusedByKestrel` |
| P7-16 | POL-7 | Invalid UTF-8, including overlong forms %C0%AE and %E0%80%AE | `PathBypassTests.InvalidUtf8IsRejected`<br>`RawTargetTests.RawInvalidUtf8IsRefusedByKestrel` |
| P7-17 | POL-7 | A . segment | `PathBypassTests.DotSegmentIsRejected` |
| P7-18 | POL-7 | A segment ending in a space in mid-path | `PathBypassTests.SegmentEndingInASpaceInMidPathIsRejected` |
| P7-19 | POL-7 | A bare : | `PathBypassTests.BareColonIsRejected` |
| P7-20 | POL-7 | The % left by an encoded slash (%2F) | `PathBypassTests.PercentLeftByAnEncodedSlashIsRejected` |
| P7-21 | POL-7, RTE-3 | The path forwarded is the path that was matched | `PathBypassTests.ForwardedPathIsTheMatchedPath`<br>`PathBypassTests.EncodedOrRecasedPlainPathIsTheDeniedPath` |
| P7-22 | POL-7, section 6.4 (Draft 28) | Lookalikes `/a／..／admin`, `/admin．`, `＼` and `∕` (U+FF0F, U+FF0E, U+FF3C, U+2215) | `PathBypassTests.LookalikeCharacterIsRejected`<br>`RawTargetTests.RawLookalikeIsRefusedByKestrel` |
| P7-23 | POL-7, section 6.4 (Draft 29) | `/admin：：$DATA`, `/ADMINI～１`, the rest of U+FF01 to U+FF5E (fullwidth letters too), `﹨`, `﹒`, `․`, `¥` and `₩` | `PathBypassTests.BestFitLookalikeIsRejected`<br>`PathBypassTests.CharacterOutsideSection64IsForwarded`<br>`RawTargetTests.RawBestFitLookalikeIsRefusedByKestrel` |
| P7-24 | POL-7, section 6.4 (Draft 29) | Space separators other than U+0020, such as U+00A0 and U+3000 | `PathBypassTests.SpaceSeparatorIsRejected`<br>`PathBypassTests.CharacterOutsideSection64IsForwarded`<br>`RawTargetTests.RawSpaceSeparatorIsRefusedByKestrel` |
| P6-01 | POL-6 | SOAPAction GetPermit, Body DeletePermit (SOAP 1.1): soap_action_mismatch | `SoapBypassTests.SoapActionNamingAnotherOperationIsMismatch` |
| P6-02 | POL-6 | Content-Type action GetPermit, Body DeletePermit (SOAP 1.2): soap_action_mismatch | `SoapBypassTests.ContentTypeActionNamingAnotherOperationIsMismatch` |
| P6-03 | POL-6 | SOAPAction and Content-Type action both present, one wrong: soap_action_mismatch | `SoapBypassTests.SoapActionAndContentTypeActionMustBothMatch` |
| P6-04 | POL-6 | A DTD: invalid_xml | `SoapBypassTests.DtdIsInvalidXml` |
| P6-05 | POL-6 | An external entity: invalid_xml | `SoapBypassTests.ExternalEntityIsInvalidXml` |
| P6-06 | POL-6 | Entity expansion: invalid_xml | `SoapBypassTests.EntityExpansionIsInvalidXml` |
| P6-07 | POL-6 | Nesting deeper than 64 in the Body, Header or after the Body: invalid_xml | `SoapBypassTests.NestingDeeperThan64IsInvalidXml` |
| P6-08 | POL-6 | XML that is not well-formed: invalid_xml | `SoapBypassTests.XmlThatIsNotWellFormedIsInvalidXml` |
| P6-09 | POL-6 | A request that is not a POST: invalid_soap_request | `SoapBypassTests.RequestThatIsNotAPostIsInvalidSoapRequest` |
| P6-10 | POL-6 | Multipart: invalid_soap_request | `SoapBypassTests.MultipartIsInvalidSoapRequest` |
| P6-11 | POL-6 | MTOM: invalid_soap_request | `SoapBypassTests.MtomIsInvalidSoapRequest` |
| P6-12 | POL-6 | Another Content-Type than text/xml or application/soap+xml: invalid_soap_request | `SoapBypassTests.OtherContentTypeIsInvalidSoapRequest` |
| P6-13 | POL-6 | A 1.2 envelope as text/xml, a 1.1 one as application/soap+xml: invalid_soap_request | `SoapBypassTests.EnvelopeOfTheOtherVersionIsInvalidSoapRequest` |
| P6-14 | POL-6 | A root element that is not a SOAP Envelope: invalid_soap_request | `SoapBypassTests.RootThatIsNotASoapEnvelopeIsInvalidSoapRequest` |
| P6-15 | POL-6 | No Body: invalid_soap_request | `SoapBypassTests.EnvelopeWithoutABodyIsInvalidSoapRequest` |
| P6-16 | POL-6 | Text directly inside the Body: invalid_soap_request | `SoapBypassTests.TextDirectlyInsideTheBodyIsInvalidSoapRequest` |
| P6-17 | POL-6 | An empty Body: soap_operation_unknown | `SoapBypassTests.EmptyBodyIsSoapOperationUnknown` |
| P6-18 | POL-6 | A Body with two child elements: soap_operation_unknown | `SoapBypassTests.BodyWithTwoChildElementsIsSoapOperationUnknown` |
| P6-19 | POL-6 | SOAPAction "" with any Body operation is not a mismatch (control) | `SoapBypassTests.EmptySoapActionIsNotAMismatch`<br>`SoapBypassTests.EmptyContentTypeActionIsNotAMismatch` |
| P6-20 | POL-6 | wsa:Action DeletePermit (2005/08), GetPermit Body: soap_action_mismatch | `SoapBypassTests.WsaActionNamingAnotherOperationIsMismatch` |
| P6-21 | POL-6 | wsa:Action DeletePermit (2004/08), GetPermit Body: soap_action_mismatch | `SoapBypassTests.WsaActionOf2004NamingAnotherOperationIsMismatch` |
| P6-22 | POL-6 | Two wsa:Action elements: invalid_soap_request | `SoapBypassTests.TwoWsaActionsAreInvalidSoapRequest` |
| P6-23 | POL-6 | A second Body: invalid_soap_request | `SoapBypassTests.SecondBodyIsInvalidSoapRequest` |
| P6-24 | POL-6 | Another Envelope child, a second Header among them: invalid_soap_request | `SoapBypassTests.OtherEnvelopeChildIsInvalidSoapRequest` |
| P6-25 | POL-6 | A Header after the Body: invalid_soap_request | `SoapBypassTests.HeaderAfterTheBodyIsInvalidSoapRequest` |
| P6-26 | POL-6 | Two SOAPAction lines, DeletePermit then GetPermit: invalid_soap_request | `SoapBypassTests.TwoSoapActionLinesAreInvalidSoapRequest` |
| P6-27 | POL-6 | Two Content-Type lines: invalid_soap_request | `SoapBypassTests.TwoContentTypeLinesAreInvalidSoapRequest` |
| P6-28 | POL-6 | A comma-separated SOAPAction: invalid_soap_request | `SoapBypassTests.SoapActionHoldingTwoActionsIsInvalidSoapRequest` |
| P6-29 | POL-6 | Two action parameters in Content-Type: invalid_soap_request | `SoapBypassTests.TwoActionParametersAreInvalidSoapRequest` |
| P6-30 | POL-6, RTE-9 | A body over the route's limit, by Content-Length and chunked: body_too_large | `SoapBypassTests.BodyOverTheRouteLimitIsBodyTooLarge` |
| P6-31 | POL-6 | SOAP 1.1 and 1.2 both work (control) | `SoapBypassTests.Soap11And12BothWork`<br>`SoapBypassTests.LegacyPermitsAnswersBothVersionsThroughTheGateway` |

## Compose smoke subset

`tests/integration/Gravenward.ComposeTests/SecuritySmokeTests.cs` runs a few of the cases black-box against the Compose
stack (TST-2): the real gateway image, Keycloak's real keys and tokens of the demo realm, and LegacyPermits over HTTPS.
The token attacks start from a real token; the HS256 key is the realm's own RSA signing key, fetched from its JWKS and
used as DER SubjectPublicKeyInfo. The tests carry the same `SecurityCase` traits.

| Compose test | Cases |
|---|---|
| `SecuritySmokeTests.RealTokenWithAlgNoneIsUnsupportedAlgorithm` | TOK-1 |
| `SecuritySmokeTests.RealTokenSignedHs256WithTheJwksKeyIsUnsupportedAlgorithm` | TOK-2 |
| `SecuritySmokeTests.PathAliasIsPathRejected` | P7-02, P7-22 |
| `SecuritySmokeTests.Soap12ActionForAnotherOperationIsSoapActionMismatch` | P6-02 |
| `SecuritySmokeTests.ExternalEntityIsInvalidXml` | P6-05 |
| `SecuritySmokeTests.WsaActionForAnotherOperationIsSoapActionMismatch` | P6-20 |

## Fuzzing (TST-6, Should)

The fuzz tests are in `tests/integration/Gravenward.SecurityTests/Fuzzing`, with no fuzzing package: seeded generators
in plain xunit tests, with iteration counts chosen to keep them within a budget of about 20 seconds in CI. Each iteration's input comes from a `Random` seeded from the
run's seed, the property's name and the iteration's number. The seed is fixed (20261224) unless
`GRAVENWARD_FUZZ_SEED` sets another; `GRAVENWARD_FUZZ_ITERATIONS` sets the iterations of every property but
`WireFuzzTests`, whose requests through the gateway `GRAVENWARD_FUZZ_WIRE_REQUESTS` sets (300 by default, at most
2000). A failure
names the property, the seed and the iteration, and shows the input with every character outside printable ASCII
escaped; for `PathCheck` and `RawTargetCheck` it also shows the smallest failing input it found by removing
characters.

| Test | Invariants |
|---|---|
| `PathFuzzTests.PathCheckAgreesWithTheRequirement` | `PathCheck` never throws and answers the same twice; it agrees with `PathRules`, POL-7 written again from the requirement (section 6.4's lookalikes included, Draft 29), with and without `allow_tilde_digit`; with it the allowed paths are a superset that differs only by 8.3 short names. |
| `PathFuzzTests.RawTargetCheckFindsEveryDotSegment` | `RawTargetCheck` never throws and answers the same twice; a target without `%` is rejected exactly when a segment of its path is `.` or `..`; every target agrees with `PathRules.IsRawTargetRejected`, which decodes each segment that holds a `%` once as strict UTF-8 and rejects exactly when a decode fails, a decoded segment is `.` or `..`, or there is no path to check. |
| `PathFuzzTests.DecisionEngineRejectsAtThePathStepExactlyWhenTheCheckDoes` | The decision engine gives `path_rejected` exactly when a route matched and the path check (with that route's `allow_tilde_digit`) or the raw target check rejected the path; never `internal_error`; the same decision twice. |
| `WireFuzzTests.ForwardedPathsPassThePathCheckAndAreTheMatchedPaths` | A few hundred random raw targets through the gateway: no 5xx; every request the upstream got has a path that passes POL-7 and equals the path its decision entry recorded, and the query as sent; only the gateway's own answers carry a request ID. |
| `SoapFuzzTests.ReaderKeepsItsInvariantsOnNearlyValidRequests` | No exception but cancellation; at most limit + 1 bytes read (a counting stream); the same answer twice; Ok only with a non-empty NCName operation, the Body's one child, that every non-empty action (`SOAPAction`, Content-Type `action`, `wsa:Action`) agrees with, and a body within the limit. |
| `SoapFuzzTests.StyleDoesNotChangeTheResult` | Other prefixes, default namespaces, whitespace and comments between elements change neither the outcome nor the operation. |
| `SoapFuzzTests.AnyDoctypeIsInvalidXml` | Once the checks before the body pass, any DOCTYPE gives `invalid_xml`, or `body_too_large` over the limit. |
| `SoapFuzzTests.NestingDeeperThan64IsInvalidXml` | More than 64 levels in the Body, a Header child or another Envelope child gives `invalid_xml`, or `body_too_large` over the limit. |
| `SoapFuzzTests.OkStaysOkUnderALargerLimit` | An Ok body stays Ok with the same operation under its exact length and any larger limit, and is `body_too_large` one byte under its length. |
| `SoapFuzzTests.ReaderNeverFailsOnChangedBytes` | Valid requests with one to four random changes: no exception but cancellation, at most limit + 1 bytes read, the same answer twice. |
| `SoapFuzzTests.ReaderNeverFailsOnRandomBytes` | The same for random bytes. |

A crash the fuzzer finds is fixed in its own `fix(core)` commit with a regression test, and listed here.
