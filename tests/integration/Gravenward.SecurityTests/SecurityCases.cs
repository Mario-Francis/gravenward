namespace Gravenward.SecurityTests;

/// <summary>One TST-6 case: its stable ID, the requirement it comes from, and what is tried.</summary>
public sealed record SecurityCase(string Id, string Requirement, string Description);

/// <summary>
/// Every TST-6 case, in each requirement's test-column order. IDs are stable: a new case gets the next free number and
/// a case that goes keeps its number unused. docs/security-tests.md lists each with its tests; CatalogueTests keeps the
/// three in step.
/// </summary>
public static class SecurityCases
{
    public static IReadOnlyList<SecurityCase> All { get; } =
    [
        // Tokens: TST-6's list, from IDN-3, IDN-4 and IDN-10.
        new("TOK-1", "IDN-4, IDN-10", "alg none, also None, NONE, signed and without kid: unsupported_algorithm"),
        new("TOK-2", "IDN-4, IDN-10", "HS256 keyed with the public key (SPKI, PEM, JWK, n): unsupported_algorithm"),
        new("TOK-3", "IDN-3, IDN-10", "Expired token: expired_token"),
        new("TOK-4", "IDN-3, IDN-10", "Wrong audience: wrong_audience"),
        new("TOK-5", "IDN-3, IDN-10", "No exp, also exp null: invalid_token"),

        // Header spoofing: RTE-3 to RTE-6, RTE-10, RTE-12, RTE-13, RTE-19.
        new("HDR-1", "RTE-5", "Caller-supplied X-Gravenward-* headers never reach the older system"),
        new("HDR-2", "RTE-5, RTE-10", "A forged X-Gravenward-Request-Id is replaced by the gateway's"),
        new("HDR-3", "RTE-5", "X-Gravenward-* in other letter cases"),
        new("HDR-4", "RTE-13, IDN-7", "Forged identity headers on a public request: neither identity header is sent"),
        new("HDR-5", "RTE-13", "Forged X-Gravenward-Subject with a token that has no sub: no subject header"),
        new("HDR-6", "RTE-3", "Connection naming an identity header or X-Forwarded-For: the gateway's own stay"),
        new("HDR-7", "RTE-6", "Spoofed X-Forwarded-For, -Proto and -Host from an untrusted peer are overwritten"),
        new("HDR-8", "RTE-19", "Trusted peer, malformed last X-Forwarded-For entry: the peer is source_ip"),
        new("HDR-9", "RTE-6, RTE-19", "Forwarded is removed, from a trusted peer too"),
        new("HDR-10", "RTE-10", "A caller's X-Request-Id is ignored; the gateway's own is returned and recorded"),
        new("HDR-11", "RTE-12", "A caller's Host never reaches the older system, which gets its own"),
        new("HDR-12", "RTE-4, IDN-7", "Authorization removed; kept with forward_token, but not for a public request"),
        new("HDR-13", "RTE-13", "CR, LF and other bytes in claims arrive percent-encoded, adding no header"),
        new("HDR-14", "RTE-5", "Two X-Gravenward-Subject lines: neither reaches the older system"),
        new("HDR-15", "RTE-5 (Draft 28)", "Underscore spellings such as X_Gravenward_Subject, public and signed in"),
        new("HDR-16", "RTE-3 (Draft 28)", "URL and method override headers removed; an overridden GET stays a GET"),
        new("HDR-17", "RTE-6 (Draft 28)", "X-Real-IP and other client IP headers, other X-Forwarded-*, X_Forwarded_*"),
        new(
            "HDR-18",
            "RTE-3, RTE-5, RTE-6 (Draft 29)",
            "Dot spellings such as X.Gravenward.Subject, X.HTTP.Method.Override, X.Real.IP and X.Forwarded.For"),

        // Paths: POL-7's test column, then the other cases of its text, then the lookalikes of section 6.4 as Draft 28
        // and Draft 29 added them.
        new("P7-01", "POL-7", "/a/../admin"),
        new("P7-02", "POL-7", "/a/%2e%2e/admin"),
        new("P7-03", "POL-7", "/a/%252e%252e/admin"),
        new("P7-04", "POL-7", "/a;x=1/admin"),
        new("P7-05", "POL-7", "/a\\..\\admin"),
        new("P7-06", "POL-7", "/a//admin"),
        new("P7-07", "POL-7", "/admin."),
        new("P7-08", "POL-7", "/admin%20"),
        new("P7-09", "POL-7", "/admin%2e"),
        new("P7-10", "POL-7", "/admin./x"),
        new("P7-11", "POL-7", "/admin..."),
        new("P7-12", "POL-7", "/admin::$DATA"),
        new("P7-13", "POL-7 (Should)", "/ADMINI~1 rejected"),
        new("P7-14", "POL-7 (Should)", "/ADMINI~1 allowed with allow_tilde_digit: true, and only that"),
        new("P7-15", "POL-7", "Control characters (%00, %01, %7F)"),
        new("P7-16", "POL-7", "Invalid UTF-8, including overlong forms %C0%AE and %E0%80%AE"),
        new("P7-17", "POL-7", "A . segment"),
        new("P7-18", "POL-7", "A segment ending in a space in mid-path"),
        new("P7-19", "POL-7", "A bare :"),
        new("P7-20", "POL-7", "The % left by an encoded slash (%2F)"),
        new("P7-21", "POL-7, RTE-3", "The path forwarded is the path that was matched"),
        new(
            "P7-22",
            "POL-7, section 6.4 (Draft 28)",
            "Lookalikes /a\uFF0F..\uFF0Fadmin, /admin\uFF0E, \uFF3C and \u2215 (U+FF0F, U+FF0E, U+FF3C, U+2215)"),
        new(
            "P7-23",
            "POL-7, section 6.4 (Draft 29)",
            "/admin\uFF1A\uFF1A$DATA, /ADMINI\uFF5E\uFF11, the rest of U+FF01 to U+FF5E (fullwidth letters too), "
                + "\uFE68, \uFE52, \u2024, \u00A5 and \u20A9"),
        new(
            "P7-24",
            "POL-7, section 6.4 (Draft 29)",
            "Space separators other than U+0020, such as U+00A0 and U+3000"),

        // SOAP: POL-6's test column, with the other cases of its text where they belong.
        new("P6-01", "POL-6", "SOAPAction GetPermit, Body DeletePermit (SOAP 1.1): soap_action_mismatch"),
        new("P6-02", "POL-6", "Content-Type action GetPermit, Body DeletePermit (SOAP 1.2): soap_action_mismatch"),
        new("P6-03", "POL-6", "SOAPAction and Content-Type action both present, one wrong: soap_action_mismatch"),
        new("P6-04", "POL-6", "A DTD: invalid_xml"),
        new("P6-05", "POL-6", "An external entity: invalid_xml"),
        new("P6-06", "POL-6", "Entity expansion: invalid_xml"),
        new("P6-07", "POL-6", "Nesting deeper than 64 in the Body, Header or after the Body: invalid_xml"),
        new("P6-08", "POL-6", "XML that is not well-formed: invalid_xml"),
        new("P6-09", "POL-6", "A request that is not a POST: invalid_soap_request"),
        new("P6-10", "POL-6", "Multipart: invalid_soap_request"),
        new("P6-11", "POL-6", "MTOM: invalid_soap_request"),
        new("P6-12", "POL-6", "Another Content-Type than text/xml or application/soap+xml: invalid_soap_request"),
        new("P6-13", "POL-6", "A 1.2 envelope as text/xml, a 1.1 one as application/soap+xml: invalid_soap_request"),
        new("P6-14", "POL-6", "A root element that is not a SOAP Envelope: invalid_soap_request"),
        new("P6-15", "POL-6", "No Body: invalid_soap_request"),
        new("P6-16", "POL-6", "Text directly inside the Body: invalid_soap_request"),
        new("P6-17", "POL-6", "An empty Body: soap_operation_unknown"),
        new("P6-18", "POL-6", "A Body with two child elements: soap_operation_unknown"),
        new("P6-19", "POL-6", "SOAPAction \"\" with any Body operation is not a mismatch (control)"),
        new("P6-20", "POL-6", "wsa:Action DeletePermit (2005/08), GetPermit Body: soap_action_mismatch"),
        new("P6-21", "POL-6", "wsa:Action DeletePermit (2004/08), GetPermit Body: soap_action_mismatch"),
        new("P6-22", "POL-6", "Two wsa:Action elements: invalid_soap_request"),
        new("P6-23", "POL-6", "A second Body: invalid_soap_request"),
        new("P6-24", "POL-6", "Another Envelope child, a second Header among them: invalid_soap_request"),
        new("P6-25", "POL-6", "A Header after the Body: invalid_soap_request"),
        new("P6-26", "POL-6", "Two SOAPAction lines, DeletePermit then GetPermit: invalid_soap_request"),
        new("P6-27", "POL-6", "Two Content-Type lines: invalid_soap_request"),
        new("P6-28", "POL-6", "A comma-separated SOAPAction: invalid_soap_request"),
        new("P6-29", "POL-6", "Two action parameters in Content-Type: invalid_soap_request"),
        new("P6-30", "POL-6, RTE-9", "A body over the route's limit, by Content-Length and chunked: body_too_large"),
        new("P6-31", "POL-6", "SOAP 1.1 and 1.2 both work (control)"),
    ];
}
