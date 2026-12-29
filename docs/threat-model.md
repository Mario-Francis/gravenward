# Threat model

This is the full version of section 10 of [requirements.md](requirements.md#10-threat-model-summary-full-version-in-docsthreat-modelmd). It says what the gateway protects against, how, where each protection stops, and what it does not protect against at all. Requirement IDs point to [requirements.md](requirements.md), the source of truth.

## What the gateway is for

The gateway sits between callers and an older system that cannot be changed. It protects:

- **the older system's operations**, so that each caller can run only the operations the policy gives it;
- **the record of what was decided**, the audit log, so that a later change to it can be found.

It does not protect the older system itself, and it is not a firewall, a rate limiter or an intrusion detection system.

### Trust boundaries

```mermaid
flowchart LR
    caller[Callers: untrusted] -->|bearer token| gw[Gateway]
    idp[Identity provider: trusted to sign tokens] -.->|keys| gw
    gw -->|checked requests| legacy[Older system: trusts the gateway]
    gw --> folder[(Audit folder: writable by the gateway host)]
    gw -->|anchors| monitor[Monitoring system: separate access control]
    auditor[Auditor] -->|gravenward verify| folder
    auditor -->|export| monitor
```

- Everything a caller sends is untrusted: the token, headers, path, host, query and body.
- The identity provider is trusted to sign only tokens it means to issue. The gateway checks the signature, issuer, audience, lifetime and algorithm, but it cannot tell a stolen valid token from a real one.
- The older system trusts the gateway. That trust is only as good as the network rules that keep other callers away from it (see [Traffic that bypasses the gateway](#weaknesses-in-the-older-system-or-traffic-that-bypasses-the-gateway)).
- Anyone who can write to the audit folder can change the log. The hash chain makes changes visible; the anchors in a separate system make a rewritten chain visible, up to the last anchor.

### What the audit log holds

The audit log never holds bodies, query string values, tokens, cookies or passwords (AUD-11, IDN-8). It does hold, for each request, the path without the query string, the method, the SOAP operation, the caller's issuer name, subject, client ID, roles and scopes, and the source IP address (section 7.7). Paths can hold record numbers, and subjects identify people. Give read access to the audit folder and to exported copies only to the people who need it.

## What it protects against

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

Each case below says how the protection works and where it stops. The automated attack cases, each with a stable ID, are listed in [security-tests.md](security-tests.md).

### A caller with a stolen shared password

**How.** Callers no longer reach the older system with a shared password. Each one needs its own bearer token from a trusted issuer (IDN-1), and the policy allows each operation only to the roles, scopes, client IDs or issuers it names (POL-5). Anything no rule allows is denied with `no_matching_rule` (POL-2), and a matching deny rule wins over any allow (POL-3). The decision names the caller, so the audit log shows who ran what.

**Limits.** This holds only if the older system cannot be reached except through the gateway (see [bypass](#weaknesses-in-the-older-system-or-traffic-that-bypasses-the-gateway)). A caller can still misuse what the policy allows it (see [misuse](#misuse-of-operations-a-caller-is-allowed-to-perform)). Public rules (`public: true`) need no token at all (IDN-7): use them only for operations that are safe for anyone, such as a health check. `require.client` alone does not tell an app's own token from a user's token obtained through that app; [entra.md](entra.md#policy-issuer-blocks) shows how to also require an app role that only applications can hold.

**Older systems that check a shared password.** The gateway cannot add a shared password to `Authorization`: it removes `Authorization` by default (RTE-4) and holds no secrets (OPS-4). An older system that expects one needs its own way to accept the gateway's calls, for example network rules that let only the gateway reach it (see [bypass](#weaknesses-in-the-older-system-or-traffic-that-bypasses-the-gateway)). A route with `forward_token: true` passes the caller's bearer token on, for older systems that can check it themselves.

### Forged or altered tokens

**How.** The gateway reads only one `Authorization: Bearer` header (IDN-10) and checks, in this order: that the token is a well-formed signed JWT (an encrypted token, JWE, is refused); that its algorithm is one of RS256, RS384, RS512, PS256, ES256 and ES384, so `none` and every `HS*` algorithm are refused (IDN-4); which issuer it names, by exact match of `iss` with each issuer's discovery `issuer` value, so a token is never checked with another issuer's keys (IDN-11); the signature, with that issuer's keys from its discovery document and JWKS (IDN-2); `exp` (required) and `nbf`, with at most 2 minutes of clock skew (IDN-3); and the audience. Claim renaming by the library is off (IDN-6).

**Limits.**

- A token that is valid but stolen passes every check (see [stolen tokens](#a-compromised-identity-provider-or-stolen-valid-tokens)).
- The time checks depend on the host's clock: a clock that is off by more than the skew gives `expired_token` or `not_yet_valid` to good tokens (AUD-14; [deploy.md](deploy.md#keep-host-time-synced)).
- **Key refresh can be used up by junk tokens (T07).** When a token names a key ID (`kid`) that is not in the issuer's cached keys, the gateway asks the library to fetch the keys again, once, and waits up to 5 seconds for the result (IDN-2, IDN-10 step 4). The library allows one such refresh per `RefreshInterval`. The gateway keeps the library default, which is 5 minutes ([ConfigurationManager DefaultRefreshInterval](https://learn.microsoft.com/en-us/dotnet/api/microsoft.identitymodel.protocols.configurationmanager-1.defaultrefreshinterval?view=msal-web-dotnet-latest)), and it keeps the library's automatic refresh, by default every 12 hours ([DefaultAutomaticRefreshInterval](https://learn.microsoft.com/en-us/dotnet/api/microsoft.identitymodel.protocols.configurationmanager-1.defaultautomaticrefreshinterval?view=msal-web-dotnet-latest)). Anyone can send a junk token: it needs no valid signature, only an allowed `alg`, the `iss` of a configured issuer and an unknown `kid`. Such a token uses up the refresh allowance for that issuer. If the issuer then starts signing with a new key, tokens signed with that key get 401 `invalid_token` until the next refresh is allowed, for up to 5 minutes. After that, the next token with an unknown key ID, junk or real, causes a refresh that fetches the current keys, so the new key works again. A token with no `kid` never asks for a refresh. Where your identity provider lets you, publish a new signing key some time before tokens are signed with it. Microsoft Entra ID says that it always publishes more than one valid key and can roll a key at any time ([Signing key rollover](https://learn.microsoft.com/en-us/entra/identity-platform/signing-key-rollover)).
- A refresh that fails keeps the cached keys and raises the metric `gravenward.issuer.key_refresh.failures` (OPS-6, TEL-2).

### Path tricks and Windows/IIS path aliases

**How.** Rules match the path as the web server decoded it, once; the gateway never decodes it again (POL-7). A path is rejected with 400 `path_rejected` if, after that decoding, it holds `%`, `\`, `;`, `:`, `//`, a `.` or `..` segment, a segment ending in `.` or a space, a control character, invalid UTF-8, or a lookalike character of section 6.4 (fullwidth forms, `∕`, `﹨`, `﹒`, `․`, `¥`, `₩` and Unicode spaces other than U+0020). This removes double encoding, dot segments, matrix parameters, `::$DATA` streams and trailing-dot and trailing-space aliases. A segment with `~` followed by a digit (an 8.3 short name such as `ADMINI~1`) is rejected unless the route sets `allow_tilde_digit: true`. Paths match case-insensitively by default, so a deny on `/admin` also blocks `/Admin` (POL-8). The path forwarded is the path that was matched.

**Limits.** A backend that really needs one of the rejected characters in a path cannot be fronted by v1 (section 6.4). A route that sets `case_sensitive_paths: true` in front of a case-insensitive backend opens case variants again. A route that sets `allow_tilde_digit: true` in front of a Windows backend opens 8.3 aliases again.

### Host variants

**How.** The port and one trailing dot are removed from the incoming `Host` before it is compared, case-insensitively, with `match.host`. A host that is then empty, has an empty label or is not a valid host name or IP address gets 400 `invalid_host` before any route is chosen (section 6.2). So `PERMITS.example.local.:443` picks the same route as `permits.example.local`.

**Limits.** Routes without `match.host` match any host. If two routes share a path prefix, the one without a host is the fallback for every other host name.

### Fake identity or forwarding headers

**How.** Before forwarding, the gateway removes every incoming header whose name starts with `X-Gravenward-` and then sets `X-Gravenward-Subject`, `X-Gravenward-Client` and `X-Gravenward-Request-Id` itself (RTE-5, RTE-13). It removes `Forwarded`, `X-Real-IP`, `True-Client-IP`, `X-Client-IP`, `CF-Connecting-IP` and every `X-Forwarded-` header other than `X-Forwarded-For`, `-Proto` and `-Host`, and it overwrites those three unless the directly connected peer is in `GRAVENWARD_TRUSTED_PROXIES` (RTE-6, RTE-19). It removes `X-Original-URL`, `X-Rewrite-URL` and the method override headers (RTE-3). Header names are matched case-insensitively with `_` and `.` read as `-`, because IIS, CGI and PHP map those spellings to the same server variable. A caller's `X-Request-Id` is ignored (RTE-10). Identity header values are percent-encoded outside visible ASCII, so a claim cannot add or split a header (RTE-13).

**Limits.**

- `GRAVENWARD_TRUSTED_PROXIES` must list only proxies you run. A wrong entry lets anyone behind it set `X-Forwarded-For` and so the logged `source_ip`. The Azure template sets it to the infrastructure subnet's range and loopback, since the platform's ingress reaches the container over loopback; anything else you add to the replica that connects over loopback (a sidecar, Dapr, built-in authentication) is then trusted too ([azure-secure-defaults.md](azure-secure-defaults.md)).
- When the incoming `Connection` header also holds `close` or `keep-alive`, the web server passes on only that token, so other header names in it are not seen and those headers are forwarded. This cannot affect the gateway's own headers, which are always removed and set again (RTE-3).
- The older system must take identity only from the `X-Gravenward-*` headers, never from a header the caller can set, and only when the request came from the gateway.

### SOAP header saying one operation, body doing another

**How.** On SOAP routes the gateway always reads the operation from the body: the local name of the first child of the SOAP Body. A `SOAPAction` header, the `action` parameter of a SOAP 1.2 Content-Type, and a WS-Addressing `wsa:Action` in the SOAP Header are each checked when present and not empty: the last segment, after the final `/` or `#` and with surrounding quotes removed, must equal that name, or the request gets 403 `soap_action_mismatch` (POL-6). More than one `SOAPAction` or `Content-Type` line, a `SOAPAction` with several values, two `action` parameters, two `wsa:Action` elements, a second Body, an extra Envelope child or a Header after the Body each give 400 `invalid_soap_request`. An empty Body, or a Body with more than one child, gives 403 `soap_operation_unknown`. The rules then match the body's operation, so a caller cannot get an allowed name checked while a denied operation runs. The demo shows this case (DEMO-1, step 4).

**Limits.** Services whose action URIs do not end in the Body element's name will be rejected (POL-6). Only the local name is compared; namespaces are ignored, so two operations with the same local name in different namespaces count as one. Multipart and MTOM requests are refused.

### Malicious XML

**How.** The SOAP reader is a forward-only XML reader with DTD processing prohibited, no resolver for external entities, a nesting depth of at most 64 for the whole envelope, and the route's body limit. A DTD, an external entity, nesting deeper than 64 or XML that is not well-formed gives 400 `invalid_xml` (POL-6, section 16).

**Limits.** Only the gateway's own reading is protected. Once a request is allowed, the body goes to the older system unchanged, and the older system's own XML parser sees it.

### Edits, deletions or reordering of log entries

**How.** Each entry holds `prev_hash`, the hash of the entry before it, and its own `hash`, the SHA-256 of its canonical JSON (AUD-3, section 7.3). `seq` goes up by exactly 1 per entry (AUD-4). `gravenward verify` recomputes every hash and reports the first changed, missing or reordered entry, bad JSON or break between files, with its file, line and `seq` (VER-2). It never changes the files it checks (VER-5). The demo shows a changed entry being found (DEMO-1, step 6), and `scripts/tamper-test.sh` checks each tamper case (TST-5).

**Limits.** The chain is not keyed. Anyone who can write the log can change an entry and recompute every later hash, and the chain then verifies on its own. Only anchors catch that, and only for entries at or before the last anchor (see the next case and [anchors](#anchors-are-not-signed)).

### Log cut short or replaced

**How.** The gateway sends anchors, the `seq` and `hash` of the newest entry on disk, to a separate monitoring system at least every 5 minutes, at startup and at a clean stop (ANC-1 to ANC-6). `gravenward verify --anchors` compares the chain with exported anchors and reports an anchor whose hash differs (`hash_differs`), an anchored `seq` missing from the chain (`missing_from_chain`, a log cut short), and, with `--all-instances`, an anchored instance with no log (`log_missing`) (VER-3). To hide a change made before an anchor, someone would also need to change or delete that anchor in the monitoring system.

**Limits.** Anchors for `seq` numbers below the first entry present are reported as `outside_retained_log`, not as missing, because older files may have been removed on purpose (VER-3, [deploy.md](deploy.md#log-retention-and-deletion)). So deleting the oldest files is not reported as a problem. Anchors only help while they are kept: keep them at least as long as the audit files. Anchoring is off when no OTLP endpoint is set (section 7.9), and anchors that cannot be exported are counted in a metric, not retried in the request path (ANC-5). The other limits are under [anchors](#anchors-are-not-signed).

### Gateway keeps serving with no log

**How.** An allowed request is forwarded only once its decision entry has been accepted by the writer and handed to the operating system (AUD-9, section 7.6). If the writer cannot write (disk full, permission error, a full queue, a lost lock or owner record), the request gets 503 `audit_unavailable` and the gateway reports not ready. There is no setting to fail open. Any internal fault in token checks, policy evaluation or audit writing ends in a deny (NFR-2).

**Limits.** "Written" means handed to the operating system, not forced to disk (see [crash loss](#loss-of-up-to-about-1-second-of-entries-in-a-crash)). A deny is answered without waiting for its entry, and once the writer's queue is 90% full, deny entries are dropped and only counted in a later `denies_dropped` entry (section 7.7).

## What it does not protect against

These are outside what the gateway can do. Plan other controls for them.

### Misuse of operations a caller is allowed to perform

The gateway checks whether a caller may run an operation, not what it does with it. A caller allowed `GetPermit` can read every permit, and one allowed `SubmitPermit` can submit false data. It does not inspect or change bodies beyond reading the SOAP operation (section 3.2). Keep rules narrow (least privilege), give each app its own client and role, and review the audit log: every decision names the caller.

### Weaknesses in the older system, or traffic that bypasses the gateway

The gateway does not fix bugs in the older system, and it cannot check a request that does not go through it. Network rules must make the gateway the only way in:

- Let the older system accept connections only from the gateway's own address range, with a firewall on its host, a network security group on its subnet, or both. Refuse every other source, including the networks the callers are on.
- On Azure, put the gateway's environment in a virtual network that can reach the older system (the template's private upstream example uses a peered network, DEP-4), and allow only the environment's infrastructure subnet to reach the older system's port. The template does not change the older system's network; that rule is yours to add.
- With Docker Compose or another container host, keep the older system on a network that only the gateway joins, and publish none of its ports. The demo stack publishes only the gateway's ports and Keycloak's, on `127.0.0.1`.
- Close any older way in that callers used before, such as a direct port or a shared password that still works from the callers' networks.
- Use HTTPS to the older system where it can, with its CA in `upstream_ca_file` (RTE-7). Plain HTTP to the older system can be read and changed by anyone on that network path (SC-8 is `partial` in [controls.json](../controls/controls.json) for this reason).

The gateway also cannot protect an older system that reads identity from somewhere a caller controls. It should trust only `X-Gravenward-*` headers on requests from the gateway.

### Someone with write access to the log who edits entries written after the last anchor

Anchors protect entries only up to the last anchor. Someone who can write the audit folder can change, remove or reorder entries written after the last anchor and recompute every later hash, and nothing in v1 will show it. With the default interval of 300 seconds (`GRAVENWARD_ANCHOR_INTERVAL_S`), that is up to about the last 5 minutes of entries at any time, plus entries not yet forced to disk, since only synced entries are anchored (ANC-6). A shorter interval narrows the window. Limit who can write the audit folder: on Azure, the share is reached only from the infrastructure subnet and with the storage account key ([azure-secure-defaults.md](azure-secure-defaults.md)).

### Someone with control of both the gateway host and the monitoring system

Someone who can write the audit log and also change or delete anchors in the monitoring system can rewrite the log and its anchors together, and verification will pass. Keep the two under separate administration where you can.

### Loss of up to about 1 second of entries in a crash

Entries are forced to disk in batches at most 1 second after they are written (AUD-10, section 7.6). A gateway crash alone loses nothing, because entries are handed to the operating system before a request is forwarded. A machine crash or power loss can lose up to about 1 second of entries, including entries for requests that were already forwarded to the older system. Such entries were never anchored (ANC-6), so their loss does not look like tampering to the verify tool.

**After a failed fsync (T12).** Entries written after the last successful fsync may be lost after a failed fsync, even once the writer recovers. When an fsync fails, the operating system may already have dropped the data that was not yet on disk, so the writer never counts those entries as synced. It refuses every append, reports not ready, and retries every 5 seconds. Once it recovers it writes `chain_recovered` with `reason: "fsync_failed"` and `last_synced_seq`. If entries after that `seq` are later found missing, `gravenward verify` reports `possible_loss_after_fsync_failure`, which is still a problem (exit 1) but named apart from tampering (section 7.6, section 7.8). Those entries may include requests that were already forwarded.

### A compromised identity provider or stolen valid tokens

The gateway trusts what the issuer signs. A compromised identity provider, or a stolen token that is still valid, passes every check. The only limit is the token's lifetime: v1 has no revocation check and no tokens bound to a client certificate or key. Keep access token lifetimes short in the identity provider, protect client secrets and certificates, and watch the audit log for callers acting out of pattern.

### Denial-of-service attacks

v1 has no rate limiting of its own (section 3.2). Some limits reduce the damage: a body size limit per route (RTE-9), an upstream timeout per route (RTE-8), the web server's limit on total request header size, and the dropping of deny entries once the audit queue is 90% full, so that denies cannot crowd out allowed requests (section 7.7). A flood of requests can still use up the gateway, the older system or the audit storage. Use the platform's own protections in front of the gateway. Junk tokens can also hold up a key rollover for up to 5 minutes (see [forged tokens](#forged-or-altered-tokens)).

## Other limits to know

### Anchors are not signed

Anchors are not signed in v1 (ANC-7). Their protection is the separate access control of the monitoring system: whoever can change or delete anchor records there can hide a rewritten log, together with write access to the audit folder. Someone who can only add records can add false anchors, which show up as `hash_differs` or `missing_from_chain` beside the real ones; that raises a false alarm but cannot hide a change, as long as the real anchors are kept. Anchoring does not protect entries written after the last anchor (see [above](#someone-with-write-access-to-the-log-who-edits-entries-written-after-the-last-anchor)).

On Azure, anchors land in the Log Analytics workspace through Application Insights. A workspace the template creates accepts Microsoft Entra sign-ins only, and who queried it is logged ([azure-secure-defaults.md](azure-secure-defaults.md)). Give write and delete rights on the workspace to as few people as you can, and not to the people who administer the gateway's audit share. Application Insights itself takes records with its connection string: its local authentication stays on (`DisableLocalAuth: false`), because the managed OpenTelemetry agent sends with the connection string ([azure-secure-defaults.md](azure-secure-defaults.md#exceptions)). So anyone who has the connection string can add anchor records, though not change or delete them. Such records raise the false alarms described above. Keep the connection string secret.

### One writer per chain across hosts

Two processes appending to one chain would break it. The gateway guards against that in two ways (AUD-13, section 7.5):

- **The lock.** The gateway holds an exclusive operating-system lock on `gravenward.lock` for its whole run. On one host this keeps a second process out. On SMB shares such as Azure Files, operating-system locks may not reach across hosts; CI found that they do not reliably do so on cifs mounts.
- **The owner record.** The writer keeps `gravenward.owner`: its boot ID and a counter that goes up every 5 seconds, written and forced to disk each time. A starting gateway that finds another boot ID's record stays not ready until the counter has not changed for 30 seconds by its own clock (no clock is compared across hosts). It then writes its own record, waits two intervals, and reads the record back; only if it is still its own does it open the chain, otherwise it stays not ready and starts over. Before each heartbeat, the holder reads the record back; if it finds another boot ID, it stops writing at once and reports not ready. A heartbeat that takes one interval or more may have written over a takeover, so the holder then writes nothing until it has taken the record again as a starting gateway does. A clean stop removes the record. A restart after a crash can wait about 40 seconds.

**The single replica (DEP-2) and the update procedure (`deploy/azure/update.sh`) remain the first protection; the owner record is the second**, for when two copies run on the share by mistake or during a platform fault. The owner record is tested in CI on two cifs mounts of one Samba share (`scripts/smb-lock-test.sh`), not yet on Azure Files itself; that is a TST-7 item in [deploy/azure/README.md](../deploy/azure/README.md#tst-7-checklist). Never delete `gravenward.owner` while a gateway runs on the share: a gateway that finds no record takes the folder at once.

### Other stated limits

- **Part of an oversized body may reach the older system (RTE-18).** When a chunked request body passes the route's limit, the call to the older system is cancelled and the caller gets 413 `body_too_large`, or the connection is closed if a response has started. The older system may already have received part of the body.
- **Clock (AUD-14).** Entry timestamps come from the host's UTC clock. The verify tool warns, and does not fail, when `ts` goes backwards. Keep host time synced ([deploy.md](deploy.md#keep-host-time-synced)).
- **Hash function and cryptography.** The chain uses SHA-256 and the token checks use the .NET libraries. No FIPS 140 validation is claimed (SC-13 is `partial` in [controls.json](../controls/controls.json)).
- **HTTP issuers.** `GRAVENWARD_ALLOW_HTTP_ISSUERS=true` lets an issuer's keys be fetched over plain HTTP, where they can be changed in transit. It exists for local demos and tests only. The gateway warns at startup and records it in `gateway_start` (IDN-12), and the Azure template never sets it.
- **Log retention.** Keeping and deleting old audit files is the operator's job (section 3.2). See [deploy.md](deploy.md#log-retention-and-deletion).
