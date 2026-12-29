# Gravenward requirements, version 1

| | |
|---|---|
| Document | Software requirements for v1 |
| Status | Draft 35, December 2026 |
| Owner | Mario-Francis Ezeobele |
| Project name | Gravenward. Called "the gateway" below. |
| License | Apache 2.0 |

How to read this: "Must" = required for v1. "Should" = wanted, but v1 can ship without it. Items marked **(v1.1)** are deliberately postponed to keep v1 realistic.

---

## 1. Purpose

### 1.1 What this document is for
It says what v1 must do, how to test each part, and what is left out.

### 1.2 The problem in plain terms
Small local governments and credit unions run older software (a permit system, a member records system) that they cannot replace. These systems often:
- let any caller with a shared password do anything, including delete records;
- keep their logs on the same server, where an administrator or attacker can edit them;
- cannot be changed to add modern sign-in or access rules.

### 1.3 What the gateway does
The gateway sits in front of the older system. Every request goes through it first. For each request it:
1. checks who the caller is, using a standard sign-in token;
2. checks whether that caller may perform that specific operation, and blocks anything not allowed;
3. writes the decision to a log in which each entry is linked to the one before it, so changes can be detected (limits in section 10);
4. sends the request on only if it is allowed.

The older system itself is not changed.

### 1.4 Who uses it
| Role | What they do with it |
|---|---|
| IT generalist at a small institution | Deploys it from the template, edits the policy file, reads the logs |
| IT service provider | Deploys it for several client institutions |
| Auditor or examiner | Runs the log verification tool and reads the control mapping file |
| Callers | Apps, vendor systems and staff tools that call the older system through the gateway |

---

## 3. Scope

### 3.1 In scope for v1
- Reverse proxy for HTTP-based older systems: REST/JSON, plain HTTP, and SOAP 1.1 and 1.2 over HTTP.
- Token checks using OpenID Connect (OIDC) discovery and JWT bearer tokens. Tested with Microsoft Entra ID and Keycloak.
- Per-operation access rules in a YAML policy file, deny by default.
- Hash-linked audit log, a verify tool, and periodic anchoring to a separate monitoring system.
- OpenTelemetry traces, metrics and logs (OTLP).
- Container image, Azure deployment template (Bicep), and a NIST SP 800-53 control mapping file.
- Sample older systems and a demo script.

### 3.2 Out of scope for v1 (not built, not claimed)
- Sign-in pages for people (login screens, cookies). v1 only checks tokens callers already have.
- SAML, LDAP, Kerberos, API keys, mutual TLS client certificates.
- Non-HTTP protocols (raw TCP, database connections, FTP, mainframe terminals).
- WebSockets and other HTTP upgrades (refused with 400), gRPC.
- CORS handling. A browser preflight (OPTIONS) without a token gets 401.
- Inspecting or changing bodies, except reading the SOAP operation name (POL-6). Responses are streamed, not buffered.
- Admin web interface, multi-tenancy, rate limiting beyond the platform.
- Log retention and deletion. That is the operator's job; the docs must say so.
- Templates for clouds other than Azure. The container itself runs anywhere (NFR-7).
- **(v1.1)** Policy hot reload, OSCAL output, daily log rotation, the gateway terminating TLS itself, `**` in the middle of a path.

---

## 4. How a request flows

```
Caller --HTTPS--> [platform ingress] --> Gateway --HTTP(S)--> Older system

Inside the gateway, in this order:
 1. Match the route (host and path prefix)
 2. Check the path (POL-7) and work out the operation (method + path, or SOAP operation)
 3. If a public rule matches, skip to step 5; otherwise validate the token
 4. Evaluate the policy (deny by default)
 5. Hand the decision entry to the audit writer (must succeed before forwarding)
 6. Forward if allowed, else return an error
 7. Write a completion entry with the result
```

---

## 5. Functional requirements

### 5.1 Routing (RTE)

| ID | Requirement | Test |
|---|---|---|
| RTE-1 | Must route requests to one or more older systems by host and path prefix, as set in the policy file. | Two routes to two sample services; each request reaches the right one. |
| RTE-2 | Requests that match no route: HTTP 404, standard error body (RTE-11), deny entry with reason `no_route`. | Unknown path. |
| RTE-3 | Allowed requests are forwarded with the same method, the same path that was matched (POL-7), the same query string and body, and all headers except: hop-by-hop headers (`Connection`, `Keep-Alive`, `Transfer-Encoding`, `Upgrade`, `TE`, `Trailer`, `Proxy-Authorization`, `Proxy-Authenticate`, `Proxy-Connection`, `Proxy-Authentication-Info`, `Proxy-Features`, `Proxy-Instruction`, `Security-Scheme`, `ALPN`, `Close`, `HTTP2-Settings`, `Upgrade-Insecure-Requests`, `Alt-Svc`), and headers removed by RTE-4 and RTE-5. Also removed: `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`, which some servers use to serve a different path or method from the one the gateway checked; and the client IP headers listed in RTE-6. These names, and the prefixes in RTE-5 and RTE-6, are matched case-insensitively with `_` and `.` read as `-`, since IIS, CGI and PHP map those spellings to the same server variable. Any header named in the incoming `Connection` header is also removed. The gateway's own headers (`X-Gravenward-*`, `X-Forwarded-*` and `Host`) are set after this removal. Known limit: when the incoming `Connection` header also holds `close` or `keep-alive`, the web server passes on only that token, so other header names in it are not seen and those headers are forwarded. This cannot affect the gateway's own headers, which are always removed and set again. | Echo service shows the values. Each listed header is removed; `Connection: X-Forwarded-For` does not remove or replace the gateway's own `X-Forwarded-For`. Each override header is removed, and an allowed GET with `X-HTTP-Method-Override: DELETE` reaches the older system as a plain GET. |
| RTE-4 | Must remove the `Authorization` header before forwarding, unless the route sets `forward_token: true`. Requests allowed by a public rule never forward `Authorization`, even with `forward_token: true`, because the token was not checked (IDN-7). | Echo service does not see it by default. A public request carrying a token on a route with `forward_token: true`: the echo service sees no `Authorization`. |
| RTE-5 | Must remove any incoming header whose name, with `_` and `.` read as `-`, starts with `X-Gravenward-` (IIS, CGI and PHP map these spellings to the same server variable), then add `X-Gravenward-Subject`, `X-Gravenward-Client` and `X-Gravenward-Request-Id`. | A caller-supplied `X-Gravenward-Subject`, `X_Gravenward_Subject` or `X.Gravenward.Subject` never reaches the older system. |
| RTE-6 | `X-Forwarded-For`, `-Proto` and `-Host`: if the connecting peer is in the trusted proxy list (`GRAVENWARD_TRUSTED_PROXIES`), append to them; otherwise overwrite them. `source_ip` in the log follows the same rule. The gateway is the trust boundary for the client IP, so it always removes incoming `Forwarded`, `X-Real-IP`, `True-Client-IP`, `X-Client-IP` and `CF-Connecting-IP` headers, and any header whose name, with `_` and `.` read as `-`, starts with `X-Forwarded-` but is not one of the three above. | Spoofed `X-Forwarded-For` from an untrusted peer is replaced. `X-Real-IP`, `Forwarded` and `X_Forwarded_For` from a caller never reach the older system. |
| RTE-7 | Must support HTTPS to the older system, with an option to trust a specific CA file. There must be no setting that turns off certificate checking. | Self-signed upstream works only with its CA configured. |
| RTE-8 | Upstream timeout per route (default 30 s); on timeout return 504 and record `upstream_timeout`. | Slow sample endpoint. |
| RTE-9 | Body size limit per route (default 10 MB). With `Content-Length` over the limit: 413 before forwarding. Chunked requests: aborted when the limit is passed, completion entry records `body_too_large`. SOAP routes always buffer the request body (needed for POL-6). | Both cases. |
| RTE-10 | A caller-supplied `X-Request-Id` is ignored. The gateway always creates its own (ULID) and returns it in `X-Request-Id`. | Check. |
| RTE-11 | All gateway errors use one JSON shape: `{"error": "<reason_code>", "request_id": "<id>"}`. No rule details or internal messages. Status codes per section 7.4. | Check each error type. |
| RTE-12 | **Host.** The older system receives its own host name, taken from `upstream`, in `Host`. The caller's host goes in `X-Forwarded-Host` (RTE-6). A per-route option to keep the caller's `Host` is postponed to v1.1. | The echo service shows the upstream host in `Host` and the caller's host in `X-Forwarded-Host`. |
| RTE-13 | **Identity headers.** Requests allowed by a public rule get no `X-Gravenward-Subject` or `X-Gravenward-Client`. For a signed-in caller, each is added only when its value exists and is not empty. Values are UTF-8, and every byte outside visible ASCII (0x21 to 0x7E), plus `%`, is percent-encoded, so a claim cannot add or split a header. `X-Gravenward-Request-Id` is always added. | A claim containing CR, LF, a space, `%` and non-ASCII text arrives percent-encoded; a token with no subject gives no `X-Gravenward-Subject`; a public request gets neither header. |
| RTE-14 | **401 responses.** Every 401 carries `WWW-Authenticate: Bearer` with no `error` or other parameters. The reason is given only in the JSON body (RTE-11). | Each 401 reason has exactly that header. |
| RTE-15 | **OPTIONS.** OPTIONS requests, including CORS preflights, go through route and rule matching like any other method. Without a token they get 401, unless a public rule allows OPTIONS on that path. | A preflight without a token gets 401; with a public rule allowing OPTIONS it is forwarded. |
| RTE-16 | **Upgrades.** A request with any `Upgrade` header, an HTTP/2 extended CONNECT, or the CONNECT method gets 400 `upgrade_not_supported` before any other check. | WebSocket upgrade, `h2c` upgrade, CONNECT and extended CONNECT are each refused. |
| RTE-17 | **Timeout detail.** `timeout_seconds` covers sending the request to the older system and receiving the response headers; going over it gives 504 `upstream_timeout`. Once headers have arrived, if the response body sends no data for `timeout_seconds`, the connection to the caller is closed and the completion entry records `upstream_timeout`. | Slow headers give 504; a stalled body closes the connection and is recorded. |
| RTE-18 | **Chunked body over the limit.** When a chunked request body passes the limit, the call to the older system is cancelled. If no response has started, the caller gets 413 `body_too_large`; otherwise the connection is closed. The completion entry records `body_too_large` either way. The older system may already have received part of the body; the docs must say so. | Both cases. |
| RTE-19 | **Forwarded headers detail.** Only the directly connected peer is checked against `GRAVENWARD_TRUSTED_PROXIES`. For a trusted peer, several header lines are first combined, then this hop's values are appended to `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`, and `source_ip` is the last address in `X-Forwarded-For` as received from that peer; if that header is missing or its last entry is not a valid IP address, `source_ip` is the peer's address. For any other peer, all three headers are overwritten and `source_ip` is the peer's address. An incoming `Forwarded` header (RFC 7239) is always removed. | Trusted and untrusted peers; spoofed `X-Forwarded-For`; malformed last entry; `Forwarded` header removed. |

### 5.2 Identity checks (IDN)

| ID | Requirement | Test |
|---|---|---|
| IDN-1 | Every request not covered by a public rule needs a bearer token. Missing token: 401 with `WWW-Authenticate: Bearer`, reason `missing_token`. | No token. |
| IDN-2 | Must validate the signature with keys from the issuer's OIDC discovery document and JWKS, using the library's caching and refresh (automatic refresh and refresh on an unknown key ID, rate-limited). Keys must be fetched at startup (not only on the first request); OPS-2 readiness depends on it. | Rotate the key on Keycloak; new tokens work after refresh. |
| IDN-3 | Must check issuer, audience, `exp` and `nbf`, with clock skew of at most 2 minutes (configurable down to 0). Tokens without `exp` and encrypted tokens (JWE) are rejected. | Expired, not-yet-valid, wrong audience, wrong issuer, no `exp`: each rejected with its reason. |
| IDN-4 | Only asymmetric algorithms are accepted (RS256/384/512, PS256, ES256/384). `none` and all HS* are rejected. | `none` and HS256-with-public-key tokens rejected. |
| IDN-5 | Must support more than one trusted issuer, each with its own audience and claim settings, using one authentication scheme per issuer. | Entra and Keycloak tokens both work on one route. |
| IDN-6 | Must read identity from configurable claims: subject (`sub`), client (`azp`, then `appid`, then `client_id`), roles (`roles`), scopes (`scp`, then `scope`, split on spaces). The library's inbound claim renaming must be off (`MapInboundClaims = false`). | User tokens and client-credentials (app) tokens from both providers map correctly. |
| IDN-7 | A rule may be marked `public: true` (no token needed). A token sent to a public rule is ignored, not validated. Public requests are logged with caller `anonymous`. | Public rule works without a token. |
| IDN-8 | Tokens, or any part of them, must never appear in the audit log, telemetry or console output. | Search all test-run outputs for the token text. |
| IDN-9 | Docs must show working Entra settings for both token versions: v2.0 (issuer `https://login.microsoftonline.com/<tenant>/v2.0`, audience usually the app's client ID) and v1.0 (issuer `https://sts.windows.net/<tenant>/`, audience often `api://...`). | Entra test (TST-3) follows the docs. |
| IDN-10 | **Validation order and reasons.** Only a token in a single `Authorization: Bearer` header is read (the scheme name is case-insensitive); tokens in the query string or cookies are ignored, and more than one `Authorization` header gives `invalid_token`. Checks run in this order, and the first failure decides the reason: (1) a token that is not a well-formed signed JWT, including an encrypted token (JWE), gives `invalid_token`; (2) an `alg` of `none`, any `HS*`, or any algorithm not listed in IDN-4 gives `unsupported_algorithm`; (3) the issuer is chosen (IDN-11); (4) a bad signature, or a key ID still unknown after one key refresh (subject to the IDN-2 rate limit), gives `invalid_token`, and a token with no key ID is checked against all of that issuer's keys; (5) a missing `exp` gives `invalid_token`, an expired token `expired_token`, and a future `nbf` `not_yet_valid`; (6) an audience not in the issuer's `audiences` gives `wrong_audience`. All of these are 401. | One test per step, including a token that is both expired and badly signed, which gives `invalid_token`. |
| IDN-11 | **Choosing the issuer.** The gateway reads `iss` from the token before verifying it and compares it, as an exact string, with the `issuer` value in each configured issuer's discovery document (not the authority URL; for Entra v1.0 tokens the two differ). Only the matching issuer's scheme validates the token. A missing `iss` gives 401 `invalid_token`. No match gives 401 `wrong_issuer`, unless an issuer's discovery document has not loaded yet, in which case the request gets 503 `issuer_unavailable`. Two issuers whose discovery documents give the same `issuer` value stop startup. | A token from issuer A is never checked with issuer B's keys; an unknown `iss` gives `wrong_issuer`; the same token while an issuer is still loading gives 503 `issuer_unavailable`. |
| IDN-12 | **HTTP issuers.** An issuer `authority` must use `https://`. An `http://` authority is allowed only when `GRAVENWARD_ALLOW_HTTP_ISSUERS=true`, for local demos and tests; the gateway then prints a warning at startup and records the setting in the `gateway_start` entry. Without the setting, an `http://` authority stops startup. | Startup fails on an `http://` authority without the setting; with it, startup succeeds, the warning prints, and `gateway_start` records it. |

### 5.3 Access policy (POL)

| ID | Requirement | Test |
|---|---|---|
| POL-1 | Access rules come from one YAML file (section 6). | Sample policy loads. |
| POL-2 | Deny anything no rule allows. Reason `no_matching_rule`. | Unlisted operation: 403. |
| POL-3 | Rules are `allow` or `deny`. If any matching deny rule applies, deny wins. | Overlapping rules. |
| POL-4 | A rule can match on HTTP method(s), path (exact, `*` for one segment, `**` only at the end for any number of segments including zero), and SOAP operation (POL-6). A trailing slash is ignored when matching (`/a/` equals `/a`). | Unit tests for each. |
| POL-5 | A rule can require any of: roles (any of the list), scopes (any of the list), a client ID, an issuer. All listed condition types must be met. A deny rule may have no `require`, meaning it applies to everyone. | Unit tests. |
| POL-6 | **SOAP operation.** On SOAP routes the gateway must always read the local name of the first child element of the SOAP Body, using a forward-only XML reader with: no DTDs, no external entities, nesting depth at most 64, and the route's body limit. If a `SOAPAction` header (SOAP 1.1) or `action` parameter in `Content-Type` (SOAP 1.2) is present and not empty, its last segment (after the last `/` or `#`, quotes removed) must equal that name, or the request is denied with `soap_action_mismatch`. Errors: 400 `invalid_soap_request` for a non-POST request, multipart or MTOM, a Content-Type other than `text/xml` (SOAP 1.1) or `application/soap+xml` (SOAP 1.2), an envelope namespace that does not match the Content-Type, a root element that is not a SOAP Envelope, no Body, or non-whitespace text directly inside the Body. 400 `invalid_xml` for XML that is not well-formed, a DTD, an external entity, or nesting deeper than 64. 403 `soap_operation_unknown` for an empty Body or a Body with more than one child element. 403 `soap_action_mismatch` when a `SOAPAction` header or Content-Type `action` is present, not empty after removing quotes, and does not equal the Body operation; if both are present, each must match. A `wsa:Action` element in the SOAP Header (namespace `http://www.w3.org/2005/08/addressing` or `http://schemas.xmlsoap.org/ws/2004/08/addressing`) is also an action and must match the Body operation, by its last segment after `/` or `#`, or the request is denied with 403 `soap_action_mismatch`. More than one `wsa:Action` is 400 `invalid_soap_request`. The Envelope must contain at most one Header, followed by exactly one Body, and nothing else; a second Body, any other Envelope child, or a Header after the Body is 400 `invalid_soap_request`. Services whose action URIs do not end in the Body element's name will be rejected; the docs must say so. Comments and whitespace are skipped. Only the local name is compared; namespaces are ignored. The depth limit applies to the whole envelope, including the SOAP Header. On SOAP routes, more than one `SOAPAction` header line, more than one `Content-Type` header line, a `SOAPAction` value holding more than one action (for example values separated by commas), or a `Content-Type` with more than one `action` parameter gives 400 `invalid_soap_request`. | Header says `GetPermit`, body says `DeletePermit`: denied. DTD and external entity payloads rejected. SOAP 1.1 and 1.2 both work. GET, multipart and MTOM requests, and a SOAP 1.2 envelope sent as `text/xml`, give 400 `invalid_soap_request`; an empty Body and a two-child Body give 403 `soap_operation_unknown`; `SOAPAction: ""` with any Body operation is not a mismatch. Body `GetPermit` with empty `SOAPAction` and `wsa:Action` ending `DeletePermit` gives 403 `soap_action_mismatch` (both WS-Addressing namespaces); two `wsa:Action` elements, a second Body, an extra Envelope child, and a Header after the Body each give 400 `invalid_soap_request`. Two `SOAPAction` lines (`DeletePermit` then `GetPermit`) with a `GetPermit` Body give 400 `invalid_soap_request`, as do two `Content-Type` lines, a comma-separated `SOAPAction`, and two `action` parameters. |
| POL-7 | **Paths.** Matching uses the path as already decoded by the web server; the gateway must not decode it again. Must deny with 400 `path_rejected` any path that, after that decoding, contains `%`, `\`, `;`, `:`, `//`, a `.` or `..` segment, a segment ending in `.` or a space, a control character, invalid UTF-8, or a lookalike character listed in section 6.4. Windows/IIS treats a trailing dot or space, and `::$DATA` style streams, as the same resource as the shorter path. **Should** also deny any segment containing `~` followed by a digit (Windows 8.3 short names), unless the route sets `allow_tilde_digit: true`. The path forwarded must be the same path that was matched. | `/a/../admin`, `/a/%2e%2e/admin`, `/a/%252e%252e/admin`, `/a;x=1/admin`, `/a\..\admin`, `/a//admin`, `/admin.`, `/admin%20`, `/admin%2e`, `/admin./x`, `/admin...`, `/admin::$DATA`, `/a／..／admin`, `/admin．`, `/admin：：$DATA` and `/ADMINI～１` all rejected; `/ADMINI~1` rejected unless `allow_tilde_digit: true`. |
| POL-8 | Paths match case-insensitively by default (many older Windows/IIS systems ignore case). A route may set `case_sensitive_paths: true`. | Deny on `/admin` also blocks `/Admin`. |
| POL-9 | The policy file is checked at startup. Any error (bad YAML, unknown field, duplicate ID, rule with no match field, `soap_operation` on a non-SOAP route, `public` combined with `require`) stops startup with the file name, the problem, and the line where available. | Broken files each stop startup. |
| POL-10 | Must provide `gravenward policy test`: given a policy file and a sample request (method, path, SOAP operation, claims), print the decision and deciding rule without running the gateway. Command shape: `gravenward policy test --policy <file> --method <m> --path <p>`, with optional `--host`, `--soap-operation`, `--issuer <name>`, `--sub`, `--client`, and repeatable `--role` and `--scope`. It runs the decision engine only (section 6.3), with no network. The path is taken as already decoded, and the POL-7 path checks and the section 6.2 host rules apply to it and to `--host`. With `--issuer`, which must name an issuer in the file, the other caller flags act as an already validated token from that issuer; without it the request carries no token. On a SOAP route `--soap-operation` is required and stands in for the Body operation; the envelope and action checks of POL-6 are not exercised. Output is short text lines (decision, reason, status, route, rule) or `--json`, and never includes token text. Exit codes: 0 when a decision is printed, 1 when it differs from `--expect allow|deny`, 2 for a usage error or a policy file that fails POL-9. It runs every POL-9 check except that `upstream_ca_file` exists and parses, and prints a note saying so; the gateway still checks it at startup. | Used in CI on the sample policy. CI runs each section 6.1 example rule, plus at least one deny per route, against `samples/policies/example.yaml` with `--expect`; exit codes 0, 1 and 2 are each tested; a SOAP route without `--soap-operation` exits 2. |
| POL-11 | **(v1.1)** Reload the policy file on change without restart. | Postponed. |

### 5.4 Audit log (AUD)

| ID | Requirement | Test |
|---|---|---|
| AUD-1 | One entry for every decision, except deny entries dropped under section 7.7, which are counted in a `denies_dropped` entry; every completion; and every gateway event: `chain_start`, `gateway_start`, `gateway_stop`, `chain_recovered`, `anchor_emitted`, `file_rotated`, `denies_dropped`. Format in section 7. | Counts match the test run, where denied requests equal the deny entries written plus the counts in `denies_dropped` entries. |
| AUD-2 | Entries are JSON Lines (UTF-8), written to files opened in append mode. The gateway never rewrites a written line, except removing a partly written last line during recovery (AUD-12). | Files parse line by line. |
| AUD-3 | Each entry has `prev_hash` (the previous entry's `hash`) and its own `hash`, computed as in section 7.3. | Recompute all hashes; all match. |
| AUD-4 | `seq` increases by exactly 1 per entry within an instance's chain, starting at 0. | Verify tool catches gaps and repeats. |
| AUD-5 | The first entry ever written by an instance is `chain_start` at `seq` 0 with `prev_hash` of 64 zeros, recording the instance ID. Every start (including the first) then writes `gateway_start`, recording gateway version, commit, and the SHA-256 of the policy file. | New log, then restart. |
| AUD-6 | Each instance has its own chain, identified by `instance_id` (a random UUID created on first start and stored in the audit folder). The chain continues across restarts. | Two instances: two separate valid chains. |
| AUD-7 | Rotate files at a set size (default 100 MB). The chain continues: the first entry of the new file links to the last entry of the old one. A `file_rotated` entry records the old file name and its last hash. | Forced rotation verifies. |
| AUD-8 | One writer, fed by a queue, writes all entries, so they are never interleaved or out of order. | 200 concurrent callers; chain verifies. |
| AUD-9 | **Fail closed.** For an allowed request, the decision entry must be accepted by the writer and written to the open file before the request is forwarded. If the writer cannot write (disk full, permission error, queue full), the request is denied with 503 `audit_unavailable` and the gateway reports not ready. There is no setting to fail open. | Make the folder read-only: 503. |
| AUD-10 | Entries are forced to disk (fsync) in batches at least every 1 second, and at shutdown and rotation. A crash can lose up to about 1 second of entries, including for requests already forwarded. The threat model must say so. | Kill with SIGKILL; chain up to the last synced entry verifies. |
| AUD-11 | Never logged: request or response bodies, query string values, tokens, cookies, passwords. The path is logged without the query string. | Inspect a request with sensitive query values. |
| AUD-12 | On restart after a crash, continue from the last complete entry. A partly written last line is moved to a `.partial` file and a `chain_recovered` entry records it. | Cut the last line mid-write; restart; verifies. |
| AUD-13 | At startup the gateway must take an exclusive lock file in the audit folder and hold the owner record (section 7.5), and stay not ready until it holds both, so two processes never write one chain (for example during a platform update), even on file systems where locks do not reach across hosts. | Start two gateways on one folder: the second never becomes ready. Two gateways on two SMB mounts of one share: the second never becomes ready, and becomes ready after the first is killed. |
| AUD-14 | Timestamps come from the host's UTC clock. The verify tool warns (does not fail) when `ts` goes backwards. The docs must say to keep host time synced. | Check. |

### 5.5 Verification tool (VER)

| ID | Requirement | Test |
|---|---|---|
| VER-1 | `gravenward verify` checks one file, a folder of rotated files, or an instance's whole chain. | Runs on test logs. |
| VER-2 | Reports OK, or the first problem with file, line, `seq`, and type: changed entry, missing entry, reordered entry, bad JSON, or break between files. | Each tamper case in TST-5. |
| VER-3 | Compares the chain with anchors from an export file (JSON Lines, as produced by the documented `az monitor log-analytics query` command or any OTLP backend export). Reports: matching anchors; anchors whose hash differs from the chain; anchored `seq` numbers missing from the chain (log cut short or replaced); and anchors for an instance ID with no chain present (log missing). Anchors for seq numbers below the first entry present are reported as outside the retained log, not as missing, because older files may have been removed for retention. | Delete the last 100 entries after an anchor: truncation reported. Remove the oldest file: its anchors are reported as outside the retained log, and the rest verifies. |
| VER-4 | Exit codes: 0 OK, 1 problem found, 2 usage or input error. `--json` output available. | CI checks. |
| VER-5 | Works without the gateway running and never changes the files it checks. | File hashes unchanged. |

### 5.6 Anchoring (ANC)

An anchor is a short checkpoint (`seq` and `hash`) sent to a separate system. To hide an edit made before that checkpoint, someone would also need access to that separate system.

| ID | Requirement | Test |
|---|---|---|
| ANC-1 | Emit an anchor at least every 5 minutes (configurable), at startup, and at clean shutdown. **Should** also emit every 10,000 entries. | Anchors arrive on schedule. |
| ANC-2 | An anchor contains: instance ID, `seq`, `hash`, entry timestamp, gateway version. | Field check. |
| ANC-3 | Anchors are emitted as OpenTelemetry log records with event name `gravenward.audit.anchor`, sent over OTLP. The Azure template must route them to Log Analytics (DEP-1). | Anchors visible with the documented query. |
| ANC-4 | Each anchor emitted is also written to the audit log as `anchor_emitted`. (The gateway cannot confirm delivery; that is why it is "emitted", not "sent".) | Field check. |
| ANC-5 | If no anchor has been emitted since the last entry, each interval emits the newest one again. A later anchor covers all earlier entries. Export failures raise a metric and never block traffic. | Block the collector; traffic continues; anchors resume. |
| ANC-6 | Must anchor only entries already forced to disk (AUD-10), so a crash cannot make a real anchor look like tampering. | Crash test with VER-3. |
| ANC-7 | Anchors are not signed in v1. Their protection is the separate access control of the monitoring system. The docs must say so, and that anchoring does not protect entries written after the last anchor. | Docs check. |

### 5.7 Telemetry (TEL)

| ID | Requirement | Test |
|---|---|---|
| TEL-1 | OpenTelemetry traces per request, continuing an incoming W3C `traceparent` and passing it on to the older system. | Trace spans both. |
| TEL-2 | Metrics: requests by route, decision and reason; request duration; upstream duration; audit write duration; audit write failures; audit queue length; free disk space in the audit folder; anchor export failures; issuer key refresh failures; dropped deny entries. | Visible in the collector. |
| TEL-3 | Operating logs (separate from the audit log) as structured JSON on the console. | Container logs parse. |
| TEL-4 | All telemetry export can be turned off; the gateway works without a collector. | Run without one. |

### 5.8 Operations (OPS)

| ID | Requirement | Test |
|---|---|---|
| OPS-1 | Gateway settings come from environment variables only (section 8). Routes, issuers and rules come from the policy file. | Each setting works. |
| OPS-2 | `/healthz/live` and `/healthz/ready` on a separate port not reachable through routes. Ready means: policy loaded, audit lock held and folder writable, and keys loaded for every issuer. | Read-only folder makes ready false. |
| OPS-3 | On SIGTERM: stop new requests, finish in-flight ones (up to 30 s), write `gateway_stop`, emit a final anchor, fsync. | Last entry is `gateway_stop`. |
| OPS-4 | No secrets in the policy file. v1 needs no secrets for token checks. | Review. |
| OPS-5 | `gravenward --version` prints version, commit and build date; the same values go in `gateway_start`. | Check. |
| OPS-6 | If an issuer's discovery document or keys cannot be loaded at startup, the gateway still starts and retries that issuer with backoff starting at 1 second, doubling to at most 30 seconds, with jitter. Until that issuer has loaded once, only tokens that select it (IDN-11) get 503 `issuer_unavailable`; public rules and other issuers keep working. Readiness (OPS-2) stays false until every issuer has loaded once. After an issuer has loaded, a later refresh failure keeps its cached keys, does not change readiness, and raises a metric (TEL-2). | Block one issuer at startup: its tokens get 503, the other issuer's tokens work, and ready is false until it loads. Block it after it loaded: its tokens still validate with cached keys. |

### 5.9 Deployment template and control mapping (DEP)

| ID | Requirement | Test |
|---|---|---|
| DEP-1 | Bicep template deploying into one resource group: Container Apps environment and gateway app; user-assigned managed identity; Key Vault (for future use, accessed by managed identity); Log Analytics workspace with a workspace-based Application Insights resource, and the OpenTelemetry route to it (the Container Apps managed OpenTelemetry agent or the in-app Azure Monitor exporter; pick one and document which signals reach Log Analytics); Azure Files share mounted as the audit folder, with mount options that let the non-root user write. | Deploys to a clean subscription. |
| DEP-2 | Single revision mode, minimum and maximum replicas 1, termination grace period 60 s. The docs explain why (AUD-6, AUD-13). Because a new revision cannot take the audit lock while the old one holds it, updates stop the running revision first and then start the new one (`deploy/azure/update.sh`): each update has a short outage, and two writers never share one chain. The docs say never to update through the portal or `az containerapp update` alone. | Template check. `update.sh` deactivates the active revision before deploying. |
| DEP-3 | Secure defaults: HTTPS ingress only, TLS 1.2 minimum, diagnostic logs on, `GRAVENWARD_TRUSTED_PROXIES` set to the environment's ingress range. Documented exceptions: the file share mount uses a storage account key; private endpoints are not included in v1. The template never sets `GRAVENWARD_ALLOW_HTTP_ISSUERS`. | `bicep lint` plus a written checklist. |
| DEP-4 | A parameter for the older system's URL, including one on a private network. | Example given. |
| DEP-5 | `controls.json` listing each NIST SP 800-53 Rev. 5 control the gateway helps with: ID, name, `status` (`supports` or `partial`), a plain statement of how, the requirement IDs that implement it, and evidence an auditor can check. List: AC-3 Access Enforcement (supports); AC-6 Least Privilege (supports); AU-2 Event Logging (supports); AU-3 Content of Audit Records (supports); AU-5 Response to Audit Logging Process Failures (supports, AUD-9); AU-8 Time Stamps (partial, host clock); AU-9 Protection of Audit Information (partial); AU-9(3) Cryptographic Protection (partial, unkeyed hash chain); AU-12 Audit Record Generation (supports); IA-2 Identification and Authentication (partial: the identity provider authenticates, the gateway verifies); IA-9 Service Identification and Authentication (partial); SC-7 Boundary Protection (partial); SC-8 Transmission Confidentiality and Integrity (partial: platform TLS; upstream may be plain HTTP); SC-13 Cryptographic Protection (partial; no FIPS 140 validation claimed); SI-4 System Monitoring (partial: supplies data only); SI-10 Information Input Validation (partial, POL-6 and POL-7). | Validates against `schema/controls.schema.json`; every requirement ID exists. |
| DEP-6 | `controls.json` and the docs state that the mapping helps an institution with its own assessment, and that using the gateway does not by itself make a system compliant. | Wording check. |
| DEP-7 | **(v1.1)** OSCAL component definition. | Postponed. |

### 5.10 Demo (DEMO)

| ID | Requirement | Test |
|---|---|---|
| DEMO-1 | A script (`scripts/demo.sh`) using the Docker Compose stack shows: an allowed request; a request denied for a missing role; a request denied for the wrong operation (including the SOAP mismatch case); and the verify tool failing after a log line is edited. | Runs end to end. |
| DEMO-2 | A short screen recording of DEMO-1 is saved with the release. | File exists. |

---

## 6. Policy file format

### 6.1 Example
```yaml
version: 1

issuers:
  - name: entra
    # v2.0 tokens; see IDN-9 for v1.0 settings
    authority: https://login.microsoftonline.com/<tenant-id>/v2.0
    audiences: [<gateway-app-client-id>]
  - name: keycloak
    authority: https://keycloak.example.local/realms/county
    audiences: [permits-gateway]
    claims: { subject: sub, client: [azp, appid, client_id], roles: roles, scopes: [scp, scope] }

routes:
  - id: permits-soap
    match:
      host: permits.example.local
      path_prefix: /PermitService.asmx
    upstream: https://legacy-permits.internal:8443
    upstream_ca_file: /etc/gravenward/ca/legacy-permits.pem
    protocol: soap            # soap | http
    timeout_seconds: 30
    max_body_mb: 10
    rules:
      - id: portal-submit
        effect: allow
        soap_operation: [SubmitPermit, GetPermitStatus]
        require: { roles: [ContractorPortal] }
      - id: vendor-read
        effect: allow
        soap_operation: [GetPermit, ListPermits]
        require: { roles: [VendorSupport] }
      - id: staff-delete
        effect: allow
        soap_operation: [DeletePermit]
        require: { roles: [PermitsSupervisor], issuer: entra }
      - id: no-delete-for-apps
        effect: deny
        soap_operation: [DeletePermit]
        require: { roles: [ContractorPortal, VendorSupport] }
      - id: integration-read
        effect: allow
        soap_operation: [GetPermit]
        require: { client: permits-sync-app }

  - id: records-rest
    match:
      path_prefix: /api/records
    upstream: http://legacy-records:8080
    protocol: http
    rules:
      - id: health
        effect: allow
        methods: [GET]
        path: /api/records/health
        public: true
      - id: read-records
        effect: allow
        methods: [GET]
        path: /api/records/**
        require: { scopes: [records.read] }
```

### 6.2 Rules for the file (POL-9 enforces these)
- `version` must be `1`.
- Route and rule IDs are unique across the file and use only letters, numbers, `-` and `_`.
- A rule needs at least one of `methods`, `path`, `soap_operation`.
- An `allow` rule needs either `require` or `public: true`, not both. A `deny` rule may have `require` or nothing.
- `soap_operation` only on `protocol: soap` routes; compared case-sensitively with the Body element's local name.
- Paths are case-insensitive unless the route sets `case_sensitive_paths: true` (POL-8).
- Unknown fields are errors (YamlDotNet strict mode). A JSON Schema (`schema/policy.v1.json`) is published for editors.
- Each issuer may have an optional `claims` block with the keys `subject`, `client`, `roles` and `scopes`. Each key takes one claim name or a list. With a list, the first claim present in the token is used. A missing key uses the IDN-6 default. Any other key is an error.
- A `roles` or `scopes` claim that holds a string is split on spaces. A claim that holds a JSON array is used as is.
- `require` may include `client`, holding one client ID or a list (any one matches). It is compared with the caller's client value from the claims mapping.
- `require.issuer` holds an issuer name from this file, not a URL.
- A route may set `upstream_ca_file`, the path to a PEM file of CA certificates trusted for that upstream. It is allowed only when `upstream` starts with `https://`. The file must exist and parse at startup. There is no setting that skips certificate checks (RTE-7).
- `match.host` is optional. It is an exact host name, compared case-insensitively, with no wildcard, port, scheme or trailing dot. Any of those in the value is an error at load. At request time the port is removed from the incoming `Host` header, then one trailing dot is removed, before comparing. A `Host` that is then empty, contains an empty label, or is not a valid host name or IP address is denied with 400 `invalid_host` before any route is chosen.
- Two routes with the same `match.host` (or both without one) and the same `path_prefix` are an error.
- A route may set `allow_tilde_digit: true` to turn off the 8.3 short-name check in POL-7. Default `false`.

### 6.3 How a decision is made
1. Find the route. Routes whose `match.host` equals the request host come first, then routes with no `match.host`. Within each group, the longest matching `path_prefix` wins. No match: 404 `no_route`.
2. Check the path (POL-7). Work out the operation: method and path, plus the SOAP operation on SOAP routes (POL-6).
3. If an allow rule with `public: true` matches the operation and no deny rule without `require` matches: allow as `anonymous` (go to step 7).
4. Validate the token (IDN). Failure: 401 with the specific reason.
5. Collect rules whose match fields fit and whose `require` the caller meets (a deny with no `require` always qualifies).
6. Any deny: 403 `explicit_deny`. Else any allow: allow (record the first allow rule in file order). Else: 403 `no_matching_rule`.
7. Write the decision entry (AUD-9), then forward or return the error.


### 6.4 Lookalike characters (POL-7)

A backend that converts paths to a non-Unicode code page can use "best-fit" mapping, which turns some characters into ASCII ones such as `.`, `/`, `\`, `:`, `;`, `%`, `~`, digits or a space. A path holding any of the following characters is rejected with 400 `path_rejected`:

- every character from U+FF01 to U+FF5E (the fullwidth forms of printable ASCII, such as `．`, `／`, `＼`, `：`, `；`, `％`, `～` and `１`);
- U+2215 `∕`, U+FE68 `﹨`, U+FE52 `﹒` and U+2024 `․`;
- U+00A5 `¥` and U+20A9 `₩`, which are `\` in the Japanese and Korean code pages;
- every Unicode space separator other than U+0020: U+00A0, U+1680, U+2000 to U+200A, U+202F, U+205F and U+3000.

There is no route option to allow them in v1. Known limit: a backend that really needs one of these characters in a path cannot be fronted by v1.

---

## 7. Audit log format

### 7.1 Decision entry example
```json
{"v":1,"seq":1042,"ts":"2026-12-20T18:04:11.512Z","instance_id":"7c3e...","type":"decision",
 "request_id":"01JF...","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736",
 "route_id":"permits-soap","method":"POST","path":"/PermitService.asmx","operation":"DeletePermit",
 "caller":{"issuer":"entra","sub":"a1b2...","client":"c3d4...","roles":["VendorSupport"]},
 "source_ip":"10.0.4.17","decision":"deny","reason":"explicit_deny","rule_id":"no-delete-for-apps",
 "policy_hash":"9f86d0...","prev_hash":"5e884898...","hash":"2c26b46b..."}
```

### 7.2 Fields
| Field | Meaning |
|---|---|
| `v` | Format version, `1` |
| `seq`, `ts`, `instance_id` | Position, UTC time (RFC 3339, milliseconds), instance |
| `type` | `decision`, `completion`, `chain_start`, `gateway_start`, `gateway_stop`, `chain_recovered`, `anchor_emitted`, `file_rotated`, `denies_dropped` |
| `request_id`, `trace_id` | Gateway request ID (RTE-10); OpenTelemetry trace ID if any |
| `route_id`, `method`, `path`, `operation` | What was asked for (path without query string) |
| `caller` | Issuer name, subject, client ID, roles and scopes used; `anonymous` for public rules |
| `source_ip` | Per RTE-6 |
| `decision`, `reason`, `rule_id` | Outcome and why |
| `policy_hash` | SHA-256 of the policy file in force |
| `upstream_status`, `duration_ms` | Completion entries only |
| `prev_hash`, `hash` | Chain links, lowercase hex SHA-256 |

### 7.3 How the hash is computed
1. Take the entry as a JSON object without the `hash` field (`prev_hash` is included).
2. Convert it to canonical JSON per RFC 8785 (JSON Canonicalization Scheme).
3. `hash` = lowercase hex SHA-256 of the UTF-8 bytes of that text.

Entries must only use strings, integers, booleans, arrays and objects (no floating-point numbers), so canonical form is simple and the verify tool can rebuild it exactly from the written line. In detail:

- **Integers:** whole numbers from -(2^53-1) to 2^53-1 only. Fractions, exponents and `-0` are refused, because RFC 8785 treats numbers as doubles and larger values cannot round-trip.
- **No null:** a field with no value is left out, never written as `null`. A missing subject (T08) is an absent `sub` key.
- **Refused input:** duplicate keys, invalid UTF-8, lone surrogates, `null`, and any type not listed above. The writer never produces them; the verify tool reports such a line as "bad JSON" (VER-2).
- **Unicode noncharacters** (such as U+FFFE and U+FDD0) are accepted, a deliberate departure from strict I-JSON, so that caller-supplied text can always be logged and can never make the writer fail (AUD-9).
- **Key order and escaping:** object keys are sorted by UTF-16 code units, and strings are escaped exactly as RFC 8785 requires (only `"`, `\` and control characters below U+0020; non-ASCII characters and `/` are written as they are).
- **The written line:** each line is exactly the canonical JSON of the whole entry, with `hash` in its sorted place, encoded as UTF-8 without a byte order mark and ended by a single LF. The verify tool therefore also reports a line that was only re-spaced or re-ordered as a changed entry.
- **Test vectors:** `docs/audit-format.md` publishes input and expected output for each rule above.

### 7.4 Reason codes and HTTP status
| Code | Status |
|---|---|
| `allowed` | (forwarded) |
| `no_route` | 404 |
| `path_rejected`, `invalid_xml`, `invalid_soap_request`, `upgrade_not_supported`, `invalid_host` | 400 |
| `missing_token`, `invalid_token`, `expired_token`, `not_yet_valid`, `wrong_issuer`, `wrong_audience`, `unsupported_algorithm` | 401 |
| `no_matching_rule`, `explicit_deny`, `soap_action_mismatch`, `soap_operation_unknown` | 403 |
| `body_too_large` | 413 |
| `upstream_error` | 502 |
| `audit_unavailable`, `issuer_unavailable`, `internal_error` | 503 |
| `upstream_timeout` | 504 |
| `client_aborted`, `shutdown_aborted` | (audit only; no response is sent) |

### 7.5 Audit folder and startup

- **Files.** The audit folder holds `instance_id` (the instance's UUID as lowercase text on one line), `gravenward.lock`, `gravenward.owner` (see Owner record), and log files named `audit-000001.jsonl`, `audit-000002.jsonl` and so on. Files are ordered by their number, never by time.
- **Start entries.** `chain_start` holds only the common fields (section 7.2). `gateway_start` adds `version`, `commit` and `build_date` (OPS-5) beside `policy_hash`, and `allow_http_issuers: true` only when that setting is on (IDN-12); otherwise the field is left out (section 7.3).
- **Lock.** The gateway holds an exclusive operating-system lock on `gravenward.lock` for its whole run; the system releases it if the process dies. A process that cannot get the lock retries every second and stays not ready (AUD-13). On SMB shares such as Azure Files, operating-system locks may not reach across hosts, so the owner record below also guards the chain.
- **Owner record.** The writer keeps `gravenward.owner` in the audit folder: its boot ID and a counter that goes up every 5 seconds, written and forced to disk each time. A starting gateway that finds another boot ID's record stays not ready until the counter has not changed for 30 seconds by its own clock (no clock is compared across hosts). It then writes its own record, waits two intervals, and reads the record back; only if it is still its own does it open the chain, otherwise it stays not ready and starts over. Before each heartbeat, the holder reads the record back; if it finds another boot ID, it stops writing at once and reports not ready. The holder writes a heartbeat at once after it creates or takes over the record, and writes any due heartbeat before its next append. A heartbeat that takes one interval or more from before its read to after its forced write may have written over a takeover: the holder then reports not ready and writes nothing until it has taken the record again as a starting gateway does. A start that finds no record creates it with an exclusive create, which fails if the file already exists, and goes on at once; a gateway whose create fails treats the record as found. A holder that finds another boot ID also stops writing and then acts as a starting gateway; before it writes again, it reruns the startup checks above from the last line on disk and then writes `gateway_start` (AUD-5) before any entry other than those the startup checks write. A holder that takes the record again after its own slow heartbeat writes `gateway_start` only if the last line on disk is not the last entry it wrote. A clean stop removes the record while it still holds the writer's own. While a gateway waits for or takes the record, a failed read or write is tried again about once a second and the 30 seconds start over; it never gives up, logs once after 30 failures in a row, and logs once more when a read or write succeeds again. A restart after a crash can wait about 40 seconds. The single replica (DEP-2) and the update procedure remain the first protection; the owner record is the second.
- **Taking the folder again.** A gateway that takes the audit folder again, after it stopped writing or after the folder was found gone, acts as a starting gateway in full: it releases `gravenward.lock` and takes it again before it waits for the owner record, and at each write check it confirms that the lock file at its path is the file it holds the lock on, and takes the folder again if not. It then applies the Restart, Missing pieces and Unfinished first start rules above, with one addition: a chain that ends before the last entry this gateway had forced to disk also keeps it not ready, and it logs why. If those rules start a new chain because the log files are gone or empty, the gateway first logs an `error` console line with event `audit_chain_lost` giving the last `seq` it had forced to disk, and the new chain carries no anchor, `last_synced_seq` or owed `fsync_failed` record from the chain that is gone. What a reopening finds is applied only once the log file is open.
- **Restart.** An empty folder starts a new chain. Otherwise the gateway continues from the last line of the highest-numbered file, after checking that the line passes the section 7.3 checks and has the same `instance_id`. If it does not, the gateway stays not ready and logs why (T12 adds recovery of a partly written last line, AUD-12).
- **Missing pieces.** If log files exist without `instance_id`, the gateway stays not ready and logs why. When `instance_id` and log files both exist, the Restart rules apply to the highest-numbered file only: lower-numbered files may have been archived or deleted by the operator for retention (section 3.2), and a gap or a missing file is reported by the verify tool, not at startup. Apart from the unfinished first start below, if the highest-numbered file is empty or its last line is incomplete, the gateway stays not ready and logs why (T12 adds recovery). Deleted logs are detected by anchors (VER-3). The docs explain how an operator deliberately starts a new chain by moving the folder's contents aside.
- **Unfinished first start.** If `instance_id` exists and there is either no log file or only an `audit-000001.jsonl` of 0 bytes, a first start was interrupted before `chain_start` was written. The gateway finishes it: it keeps the existing `instance_id`, writes `chain_start` at `seq` 0, and logs a warning. This is safe because no entry, and so no anchor, can exist for that `instance_id` yet; a log that held entries and was emptied later is still caught by its anchors (VER-3). Deleted logs are detected by anchors, not by these folder rules.
- **Queue.** The writer's queue holds at most 10,000 entries. A full queue counts as "cannot write" under AUD-9: the request gets 503 `audit_unavailable` and readiness turns false. Readiness turns true again on its own once the writer has written successfully and the queue is below half full.

### 7.6 Durability details

- **Written and synced.** "Written" in AUD-9 means the entry is handed to the operating system: the application's buffers are flushed before the request is forwarded, so a gateway crash alone loses nothing. Entries are then forced to disk (fsync) at most 1 second after being written, and at rotation and shutdown, so only a machine crash or power loss can lose up to about 1 second of entries (AUD-10). The writer keeps the last synced `seq`, and only synced entries are anchored (ANC-6).
- **Rotation size.** `GRAVENWARD_AUDIT_ROTATE_MB` is in MiB, a whole number from 1 to 10,240; any other value stops startup. A file rotates before an entry that would take it past the size; an entry larger than the size gets a new file of its own.
- **`file_rotated`.** It is the first entry of the new file and holds `old_file` and `old_last_hash`, which equals its own `prev_hash`, so the new file can be checked on its own.
- **Partial last line (AUD-12).** At startup, any bytes after the last LF of the highest-numbered file are moved to `audit-00000N.jsonl.partial` (then `.partial.2` and so on), the file is cut back to its last LF and synced, and `chain_recovered` records `reason: "partial_line"`, `partial_file` and `partial_bytes`, never the bytes themselves. Files ending in `.partial` are never read as logs. If this leaves a 0-byte `audit-000001.jsonl`, the unfinished first start rule (section 7.5) applies. A complete last line that fails the section 7.3 checks is a changed entry, not a crash, and keeps the gateway not ready.
- **Empty highest file.** If the highest-numbered file is empty and is not `audit-000001.jsonl`, a rotation was cut short: the gateway recovers the file before it if needed, continues from that file's last entry, and writes `file_rotated` into the empty file. If the file before it is missing, the gateway stays not ready.
- **Write errors.** A failed write or fsync makes the writer refuse every append and the gateway report not ready. Every 5 seconds the writer reruns the startup recovery and becomes ready again once it succeeds. To notice a folder that turned read-only while idle, the writer also creates and removes `.gravenward-write-check` every 5 seconds. After a failed fsync the system may already have dropped the unsynced data, so the writer never counts those entries as synced. When it recovers from such a fault it writes `chain_recovered` with `reason: "fsync_failed"` and `last_synced_seq`. If entries after that seq are later found missing, the verify tool reports a possible loss after a recorded fsync failure, not tampering (T14). The threat model must state this limit.

### 7.7 Request entries

- **Which requests.** Every request on the main port gets one `decision` entry, allow or deny, including requests refused before any other check (for example `upgrade_not_supported` or `invalid_host`). Every forwarded request also gets a `completion` entry. Requests on the health port get none.
- **Waiting.** An allowed request waits for its decision entry (AUD-9). A deny is answered without waiting, and a deny entry that could not be written is noted in the operating log. Once the queue is 90% full, deny entries are dropped instead of queued and counted, so that denies cannot crowd out allowed requests; when space returns, the writer records the count in one `denies_dropped` entry, and a metric counts dropped entries (TEL-2).
- **`caller`.** It holds `issuer`, `sub`, `client`, `roles` and `scopes`, each left out when empty. It is `anonymous` for a request allowed by a public rule, holds only `issuer` for a failed token once an issuer was chosen (IDN-11), and is left out when no token was checked.
- **Size.** Claims are recorded as they are. Entry size is bounded by the web server's limit on total request header size (32 KB by default), which the gateway must not raise.
- **`path` and `method`.** Written as received: the decoded path without the query string. Any character that canonical JSON cannot hold (section 7.3) becomes U+FFFD; this can only happen for requests rejected by POL-7.
- **`trace_id`.** Taken from a valid incoming `traceparent`, and left out otherwise.
- **`completion`.** Holds `request_id`, `trace_id`, `route_id`, `method`, `path`, `operation`, `upstream_status` (left out when no response arrived), `duration_ms` in whole milliseconds, and `reason`.
- **Shutdown (OPS-3).** The gateway stops accepting requests, lets in-flight ones finish for up to 30 seconds, gives any still running a `completion` with reason `shutdown_aborted`, then writes `gateway_stop` with the common fields only, forces the log to disk and exits. The final anchor is added in T15.

### 7.8 Verify tool details

- **Command.** `gravenward verify <file-or-folder> [--anchors <file>] [--json] [--all-instances]`. A folder is one instance's whole chain (section 7.5). With `--all-instances`, the path is a parent folder with one instance folder per subfolder. A subfolder's instance is the one its `instance_id` file names, not the subfolder's name. Subfolders with neither an `instance_id` file nor log files are skipped; a subfolder with log files but no `instance_id` file is a break between files. A parent folder that holds log files itself, or two subfolders with the same `instance_id`, is a usage error (exit 2). `--all-instances` works with or without `--anchors`. Exit codes follow VER-4.
- **Chain rules.** The folder's `instance_id` must match the entries. `audit-000001.jsonl` must start at `seq` 0 with `chain_start`, and every higher-numbered file must start with `file_rotated` linking to the file before it. Files below the first one present are allowed (retention), and the report gives the first `seq` checked. An `instance_id` with no log files is an empty chain.
- **Problems (VER-2).** The first problem stops the check and is reported with file, line, `seq` and type:
  - bad JSON: the line is not allowed input under section 7.3.
  - changed entry: a hash mismatch, or a line that is not in canonical form. When an entry's `prev_hash` does not match an earlier line whose own hash is correct, the earlier line is reported as changed.
  - missing entry: `seq` jumps forward.
  - reordered entry: `seq` repeats or goes back, or a missing `seq` turns up further on.
  - break between files: a gap in file numbers, a file whose first `file_rotated` does not link to the file before it, or entries whose `instance_id` differs from the folder's.
  - possible loss after a recorded fsync failure: a `seq` gap, or a line starting with NUL bytes, that comes after the `last_synced_seq` of a later `chain_recovered` entry with `reason: "fsync_failed"`. If the bytes after the NULs on the same line are an entry of the chain, they are checked as the next entry; otherwise they are treated as part of the lost region. A NUL line longer than the 1 MiB line limit stays bad JSON. This is still a problem (exit 1), but it is named separately from tampering (section 7.6).
- **Warnings.** These do not change the exit code: `ts` going backwards (AUD-14); a partly written last line in the highest-numbered file; a `.partial` file that no `chain_recovered` entry records. An allow with no `completion` is not reported.
- **Anchor file (VER-3).** JSON Lines, one anchor per line, with the ANC-2 fields at the top level: `instance_id`, `seq`, `hash`, `ts`, `gateway_version`. These are also the OpenTelemetry attribute names (ANC-3), so the documented `az monitor log-analytics query` output only needs `jq -c '.[]'`. Identical duplicate lines count once. Each anchor is reported as matched; hash differs (problem, including two anchors for the same `seq` with different hashes); missing from chain (problem); outside the retained log; outside the checked file (when one file is checked on its own); or not checked (above an earlier chain problem). Anchors for another `instance_id` are listed as "other instance, not checked"; with `--all-instances`, an anchor `instance_id` with no instance folder is a "log missing" problem.
- **`--json`.** One object with `result` (`ok`, `problem` or `error`), `problem` (type, file, line, `seq`, detail), `warnings`, `anchors` (counts per category) and `checked` (files, entries, first and last `seq`, `instance_id`).


### 7.9 Anchoring details

- **What is anchored (ANC-6).** The newest entry already forced to disk, whatever its type. The startup anchor comes after `gateway_start` is on disk.
- **Schedule (ANC-1).** Every `GRAVENWARD_ANCHOR_INTERVAL_S` seconds, a whole number from 1 to 300 (default 300); any other value stops startup. An extra anchor is emitted once the last synced `seq` is 10,000 past the last anchor.
- **`anchor_emitted` (ANC-4).** Holds `anchor_seq`, `anchor_hash` and `anchor_ts`, the anchored entry's `seq`, `hash` and `ts`. When an interval sends the same anchor again because no entry was written since (ANC-5), no second `anchor_emitted` is written, so an idle gateway's log does not grow. An `anchor_emitted` entry does not count as a new entry for ANC-5.
- **Shutdown (OPS-3).** `gateway_stop` is written and forced to disk, then the final anchor names `gateway_stop`. No `anchor_emitted` follows it, because nothing follows `gateway_stop` (section 7.7). The export flush at shutdown is given at most 5 seconds.
- **Log record (ANC-3).** Event name `gravenward.audit.anchor`, severity Information, body the fixed text `gravenward.audit.anchor`, the same as the event name and never an anchor field or anything secret (AUD-11), since a record with an empty body may never reach Log Analytics (TST-7), resource `service.name` `gravenward`. Attributes: `instance_id`, `seq` (integer), `hash`, `ts` (string, as in the entry) and `gateway_version`, the names section 7.8 reads.
- **Export off or failing.** With no `OTEL_EXPORTER_OTLP_ENDPOINT`, no anchors are emitted, no `anchor_emitted` is written, and startup logs a warning that anchoring is off. The protocol follows `OTEL_EXPORTER_OTLP_PROTOCOL`. Export uses a bounded queue; failures and dropped anchors are counted (TEL-2), never retried in the request path, and never block traffic (ANC-5).
- **Recording edge cases (ANC-4).** A new anchor is emitted only when the writer is ready and the last anchor's `anchor_emitted` is written. While that entry is owed, each interval sends the last anchor again instead (ANC-5). A write that hangs is waited for at most 1 second per check, and a refused write is tried again on later checks, never after `gateway_stop`; after a partial write, a retry can rarely leave two `anchor_emitted` entries for one anchor, which harms neither the chain nor the verify tool. An anchor dropped because the export queue is full was not emitted, so it gets no `anchor_emitted`; it still counts as that interval's anchor, and the next interval tries again. The export failure metric counts anchor records, failed or dropped; anchors still queued when the 5-second shutdown flush runs out count as dropped.

---

## 8. Configuration (environment variables)

| Setting | Variable | Default |
|---|---|---|
| Policy file | `GRAVENWARD_POLICY_PATH` | `/etc/gravenward/policy.yaml` |
| Audit folder | `GRAVENWARD_AUDIT_DIR` | `/var/lib/gravenward/audit` |
| Rotation size (MB) | `GRAVENWARD_AUDIT_ROTATE_MB` | `100` |
| Anchor interval (s) | `GRAVENWARD_ANCHOR_INTERVAL_S` | `300` |
| Clock skew (s) | `GRAVENWARD_CLOCK_SKEW_S` | `120` |
| Trusted proxies (CIDR list) | `GRAVENWARD_TRUSTED_PROXIES` | none |
| Listen address | `GRAVENWARD_LISTEN` | `0.0.0.0:8080` |
| Health listen address | `GRAVENWARD_HEALTH_LISTEN` | `0.0.0.0:8081` |
| Allow `http://` issuers (demo and tests only) | `GRAVENWARD_ALLOW_HTTP_ISSUERS` | `false` |
| OTLP endpoint | `OTEL_EXPORTER_OTLP_ENDPOINT` | none (export off) |
| OTLP protocol | `OTEL_EXPORTER_OTLP_PROTOCOL` (`grpc` or `http/protobuf`) | `grpc` |
| Turn all telemetry off | `OTEL_SDK_DISABLED` | `false` |

**Telemetry export (TEL-1 to TEL-4).** One endpoint and protocol carry anchors, traces, metrics and logs. With no `OTEL_EXPORTER_OTLP_ENDPOINT`, or with `OTEL_SDK_DISABLED=true`, nothing is exported: no traces, metrics or logs over OTLP, and no anchors and no `anchor_emitted` entries, with the warning that anchoring is off (section 7.9). There are no per-signal switches in v1, and the per-signal `OTEL_EXPORTER_OTLP_*_ENDPOINT` and `*_PROTOCOL` variables are not supported; `OTEL_EXPORTER_OTLP_HEADERS` and `OTEL_EXPORTER_OTLP_TIMEOUT` work as the OpenTelemetry SDK defines them. Operating logs always go to the console as one JSON object per line (TEL-3), and also over OTLP when export is on. Telemetry never holds a request path, query value, token or body (AUD-11): spans and metrics name the route ID, rule ID and SOAP operation only. The audit log's `trace_id` comes only from a valid incoming `traceparent` (section 7.7), so the log is the same whether export is on or off; when the gateway starts the trace itself, the span carries `gravenward.request_id` for matching.

**Console log details (TEL-3).** Each line has `ts`, `level`, `category`, `event`, `message` and, when there is one, `exception` (the type name only). When the console queue (2,500 lines) is full, lines are dropped, and a `log_records_dropped` warning says how many. An error that stops startup or the host, such as malformed `OTEL_EXPORTER_OTLP_HEADERS` or a port in use, is one `critical` line, and the exit code is 1. `OTEL_LOG_LEVEL` and the `OTEL_DOTNET_SELF_DIAGNOSTICS_*` variables are removed at startup with a warning that names them but not their values, because they would make the SDK print plain text and the endpoint. `OTEL_SDK_DISABLED` is read whatever the case of its name; two spellings with different values stop startup. All signals and anchors share one `service.instance.id` for each process.

Incoming TLS is handled by the platform ingress in v1.

---

## 9. Non-functional requirements

| ID | Requirement | How checked |
|---|---|---|
| NFR-1 | Added latency at 200 requests per second on 2 vCPU / 4 GB must be **measured and reported** (target: 95th percentile under 10 ms). | Load test results in `docs/performance.md`. |
| NFR-2 | Any internal error in token checks, policy evaluation or audit writing ends in a deny, never an allow. | Fault injection tests. |
| NFR-3 | Memory at the NFR-1 load is measured and reported (target under 256 MB). | Load test. |
| NFR-4 | Starts in under 5 s with reachable issuers (OPS-6 covers unreachable ones). | Measured. |
| NFR-5 | Container runs as a non-root user and works with a read-only root filesystem except the audit folder. ASP.NET Data Protection keys are kept in memory only, since the gateway issues no cookies or protected data, so a read-only start logs no warning. | `docker run --read-only` test. |
| NFR-6 | No known high or critical vulnerabilities at release. | `dotnet list package --vulnerable` and a container image scan (Trivy or Grype) in CI. |
| NFR-7 | Runs on any Linux container host, not only Azure. | Docker Compose demo. |
| NFR-8 | An IT generalist can follow the README to run the local demo. | One outside tester tries it; time recorded. |

---

## 10. Threat model (summary; full version in `docs/threat-model.md`)

### 10.1 What it protects against
| Threat | Protection |
|---|---|
| A caller with a stolen shared password calls any operation | Each caller has its own token; per-operation rules (IDN, POL) |
| Forged or altered token | Signature, issuer, audience, time and algorithm checks (IDN-2 to IDN-4) |
| Path tricks to reach blocked operations | POL-7, POL-8 |
| Windows/IIS path aliases (trailing dot or space, `::$DATA`, 8.3 short names) reaching a denied path | POL-7 |
| Host variants (trailing dot, case, port) reaching a looser route | 6.2 host rule |
| Fake identity or forwarding headers | RTE-5, RTE-6, RTE-10 |
| SOAP header saying one operation, body doing another | POL-6 (SOAPAction, Content-Type action and WS-Addressing Action all checked) |
| Malicious XML | POL-6 limits |
| Edits, deletions or reordering of log entries | Hash chain and verify tool, **unless** the editor recomputes all later hashes. That case is detected only for entries at or before the last anchor (ANC, VER-3). |
| Log cut short or replaced | Anchors in a separate system (VER-3) |
| Gateway keeps serving with no log | Fail closed (AUD-9) |

### 10.2 What it does not protect against (stated plainly in the docs)
- Misuse of operations a caller is allowed to perform.
- Weaknesses in the older system, or traffic that bypasses the gateway. Network rules must make the gateway the only way in; the docs explain how.
- Someone with write access to the log who edits entries written after the last anchor.
- Someone with control of both the gateway host and the monitoring system.
- Loss of up to about 1 second of entries in a crash (AUD-10).
- A compromised identity provider or stolen valid tokens (limited only by token lifetime).
- Denial-of-service attacks.

---

## 11. Testing

| ID | Type | Covers |
|---|---|---|
| TST-1 | Unit | Policy matching and decisions, path checks, SOAP extraction, claim mapping, canonical JSON and hashing. Target 80% line coverage on core libraries. |
| TST-2 | Integration | Two suites. The in-process suite (its own gateway, a fake identity provider and a policy per test) covers every automatable test in section 5. The Compose suite runs black-box against the Docker Compose stack (gateway, sample SOAP and REST services, Keycloak, OpenTelemetry collector, and LegacyPermits over HTTPS with a throwaway test CA): real token mapping and audience checks, both routes, the POL-6 denies including `soap_action_mismatch`, spoofed headers, health ports, audit entries, the anchor and spans in the collector, and no token text anywhere. After it, CI stops the gateway, checks that the last entry is `gateway_stop`, and runs `gravenward verify` and the tamper script on the audit folder. |
| TST-3 | Entra | Run manually once per release with a free Entra ID tenant, following IDN-9 docs; results recorded. |
| TST-4 | Load | NFR-1, NFR-3, and chain verification after the run (AUD-8). |
| TST-5 | Tamper | Script that changes a field, deletes a line, swaps lines, cuts off the end, and replaces a file; each caught by VER-2 or VER-3. It also rewrites the end of the chain with every later hash recomputed, which only anchors catch (VER-3, section 10.1). Part of the demo. |
| TST-6 | Security | Token attack cases (alg `none`, HS256 with the public key, expired, wrong audience, no `exp`); header spoofing, including underscore and dot spellings, URL and method override headers, and other client IP headers; every POL-6 and POL-7 bypass case, including the Windows/IIS alias and lookalike cases. Each case has a stable ID listed in `docs/security-tests.md` with its test. **Should:** fuzz the path and SOAP parsers. |
| TST-7 | Template | Deploy the Bicep template to a test subscription, run the demo, tear down. |

---

## 12. Release and project security

| ID | Requirement |
|---|---|
| REL-1 | CI (GitHub Actions) on every pull request: build, tests (except TST-3, TST-7), CodeQL, NFR-6 scans. Repository settings: Dependabot alerts and updates, secret scanning with push protection. |
| REL-2 | Container image in GitHub Container Registry, signed with Sigstore cosign keyless signing from GitHub Actions. |
| REL-3 | CycloneDX SBOM attached to each release and attested to the image (`cosign attest --type cyclonedx`). |
| REL-4 | `SECURITY.md` with GitHub private vulnerability reporting and a target to acknowledge within 7 days. |
| REL-5 | OpenSSF Scorecard workflow and badge. |
| REL-6 | Semantic versioning; `CHANGELOG.md` per release; first public release v0.1.0. |
| REL-7 | `SUPPORT.md`: security fixes for the latest v0 minor release; monthly dependency updates. |
| REL-8 | `README.md` (problem, quick start, architecture diagram, policy example, demo), `LICENSE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`. |
| REL-9 | Branch protection on `main`: pull requests only, CI must pass. |

---

## 15. Repository layout

```
/src
  Gravenward.Gateway/ ASP.NET Core host, YARP setup, middleware, anchoring
  Gravenward.Core/    Policy model, matching, decisions, claim mapping (no web dependencies)
  Gravenward.Audit/   Writer, canonical JSON, rotation, recovery, lock, owner record
  Gravenward.Cli/     "gravenward" command: verify, policy test, version
/samples
  LegacyPermits/    Sample SOAP service
  LegacyRecords/    Sample REST service
  policies/         Example policy files
/deploy
  azure/            Bicep template and parameters
  compose/          Docker Compose: gateway, samples, Keycloak, OTel collector
/schema             policy.v1.json, controls.schema.json
/controls           controls.json
/docs               architecture.md, threat-model.md, performance.md, deploy guides
/tests              unit, integration, load, tamper
/scripts            demo.sh, tamper-test.sh
```

---

## 16. Technology

| Area | Choice |
|---|---|
| Runtime | .NET 10 (LTS), C# |
| Proxy | YARP (Yarp.ReverseProxy) |
| Tokens | Microsoft.AspNetCore.Authentication.JwtBearer, one scheme per issuer, `MapInboundClaims = false` |
| YAML | YamlDotNet in strict mode; JSON Schema published for editors |
| Canonical JSON | Small, well-tested RFC 8785 implementation in Gravenward.Audit (simple because entries have no floats) |
| XML | `XmlReader` with `DtdProcessing.Prohibit`, `XmlResolver = null`, depth limit |
| Telemetry | OpenTelemetry .NET SDK, OTLP exporter |
| CLI | System.CommandLine |
| Tests | xUnit, Testcontainers, k6 |
| Deployment | Bicep: Container Apps, Key Vault, Log Analytics, Application Insights, Azure Files |

---

## 17. Milestones

| Milestone | Contents | Done when |
|---|---|---|
| M1 Core | Routing, token checks, policy engine, `policy test` | All RTE, IDN, POL tests pass |
| M2 Audit | Writer, lock, rotation, recovery, verify, anchoring, telemetry | All AUD, VER, ANC, TEL tests pass; TST-5 passes |
| M3 Package | Compose demo, Bicep template, controls.json, docs, threat model | DEMO-1 runs; template deploys; one outside tester completes the demo |
| M4 Release | CI, signing, SBOM, security files, v0.1.0, recording | Signed v0.1.0 with SBOM; metrics log started |

v1 is done when M1 to M4 are complete and every "must" passes its test.

**Time estimate:** with the (v1.1) items postponed, plan for about **8 to 10 weeks** of nights and weekends. If time runs short, cut "should" items and NFR targets first. Never cut: POL-6, POL-7, POL-8, AUD-9, AUD-13, the rest of AUD, VER, ANC, and TST-5.

---

