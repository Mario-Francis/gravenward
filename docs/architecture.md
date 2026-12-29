# Architecture

This page describes how the gateway is built and what happens to a request. The requirement IDs point to [requirements.md](requirements.md), which is the source of truth. Where this page and the requirements differ, the requirements win.

## Components

The code is in four projects under `src/`:

| Project | What it holds |
|---|---|
| `Gravenward.Gateway` | The ASP.NET Core host and the gateway process: Kestrel listeners for the main and health ports, the request pipeline, token checks (one JwtBearer scheme per issuer), forwarding with YARP, the audit recorder that builds entries, anchoring, telemetry and the JSON console logger |
| `Gravenward.Core` | The policy model and loader (strict YAML, section 6.2 checks), path checks (POL-7), path matching, the SOAP operation reader (POL-6) and the decision engine (section 6.3). It has no web dependencies |
| `Gravenward.Audit` | Canonical JSON (RFC 8785, section 7.3), entry hashing, and the audit writer: queue, files, rotation, fsync, recovery, the lock and the owner record |
| `Gravenward.Cli` | The `gravenward` command: `verify`, `policy test` and `--version` |

```mermaid
flowchart TB
    subgraph process[Gateway process]
        main[Main port listener, 8080] --> pipeline[Request pipeline]
        pipeline --> engine[Decision engine, Core]
        engine --> tokens[Token validator, one scheme per issuer]
        pipeline --> recorder[Audit recorder]
        recorder --> writer[Audit writer, Audit]
        pipeline --> yarp[Forwarder, YARP]
        anchors[Anchor service] --> writer
        healthport[Health port listener, 8081] --> checks[Readiness checks]
        checks --> writer
        checks --> tokens
    end
    yarp --> legacy[Older system]
    tokens -.-> idp[Identity provider: discovery document and JWKS]
    writer --> folder[(Audit folder: instance_id, gravenward.lock, gravenward.owner, audit-NNNNNN.jsonl)]
    anchors --> otlp[OTLP endpoint]
    pipeline --> otlp
    cli[gravenward verify] -.->|reads only| folder
    cli -.->|reads| export[Exported anchors, JSON Lines]
```

## Settings and startup

Settings come from environment variables only (OPS-1, section 8): `GRAVENWARD_POLICY_PATH`, `GRAVENWARD_AUDIT_DIR`, `GRAVENWARD_AUDIT_ROTATE_MB`, `GRAVENWARD_ANCHOR_INTERVAL_S`, `GRAVENWARD_CLOCK_SKEW_S`, `GRAVENWARD_TRUSTED_PROXIES`, `GRAVENWARD_LISTEN`, `GRAVENWARD_HEALTH_LISTEN`, `GRAVENWARD_ALLOW_HTTP_ISSUERS`, and the OpenTelemetry variables `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_PROTOCOL` and `OTEL_SDK_DISABLED`. Routes, issuers and rules come from the policy file (POL-1). A value that does not parse, or a policy file that fails a section 6.2 check, stops startup with one `critical` console line and exit code 1 (POL-9, TEL-3).

At startup the gateway first loads and checks the policy file, then reads the settings, and stops if either is wrong. An `http://` issuer authority also stops it, unless `GRAVENWARD_ALLOW_HTTP_ISSUERS=true` (IDN-12). It then builds the host and:

- loads each issuer's discovery document and keys, retrying with backoff an issuer that cannot be reached (IDN-2, OPS-6);
- opens the audit folder: takes `gravenward.lock` and the owner record, reads the last line of the highest-numbered file, and writes `chain_start` (first start only) and `gateway_start` (AUD-5, AUD-13, section 7.5);
- sends the first anchor once `gateway_start` is on disk (ANC-1, section 7.9).

An issuer that cannot be reached does not stop startup: until it has loaded once, only tokens that select it get 503 `issuer_unavailable` (OPS-6). The gateway reports ready only once all three hold (OPS-2): the policy is loaded, the writer holds the lock and the owner record and can write, and every issuer has loaded at least once.

## The request path

Every request on the main port goes through the same steps (section 4, section 6.3). The first failure decides the answer.

```mermaid
sequenceDiagram
    participant C as Caller
    participant G as Gateway
    participant I as Identity provider keys (cached)
    participant W as Audit writer
    participant L as Older system
    C->>G: Request with Authorization: Bearer token
    G->>G: New request ID (ULID), refuse Upgrade or CONNECT (400)
    G->>G: Match route by host and path prefix (404 no_route)
    G->>G: Check the path (400 path_rejected)
    G->>G: SOAP route: read the Body operation, check SOAPAction and wsa:Action
    alt a public rule matches
        G->>G: Allow as anonymous, the token is not read
    else
        G->>I: Validate the token with the chosen issuer's keys (401 with its reason)
        G->>G: Evaluate the rules: any deny wins, else the first allow, else no_matching_rule
    end
    alt allowed
        G->>W: Decision entry, and wait until it is written
        W-->>G: Written (or refused: 503 audit_unavailable)
        G->>L: Forward with the RTE header rules
        L-->>G: Response, streamed back
        G-->>C: Response with X-Request-Id
        G->>W: Completion entry (upstream_status, duration_ms, reason)
    else denied
        G->>W: Decision entry (not waited for)
        G-->>C: JSON error with the reason and the request ID
    end
```

The steps in more detail:

1. **Request ID and upgrades.** The gateway makes a ULID request ID and ignores any `X-Request-Id` the caller sent (RTE-10). A request with an `Upgrade` header, an HTTP/2 extended CONNECT or the CONNECT method gets 400 `upgrade_not_supported` before any other check (RTE-16).
2. **Route.** The port and one trailing dot are removed from `Host`; a malformed host gets 400 `invalid_host`. Routes with a matching `match.host` come first, then routes with none, and the longest `path_prefix` wins. No match gives 404 `no_route` (RTE-1, RTE-2, section 6.2).
3. **Path.** The decoded path is checked for the POL-7 patterns (`%`, `\`, `;`, `:`, `//`, dot segments, a segment ending in a dot or a space, control characters, invalid UTF-8, the lookalike characters of section 6.4, and 8.3 short names unless the route allows them). A rejected path gets 400 `path_rejected`. Matching is case-insensitive unless the route sets `case_sensitive_paths` (POL-8).
4. **SOAP operation.** On a `protocol: soap` route the body is buffered up to the route's limit and read with a forward-only XML reader: no DTDs, no external entities, depth at most 64. The operation is the local name of the first child of the SOAP Body. A `SOAPAction` header, a Content-Type `action` parameter or a WS-Addressing `wsa:Action` that names another operation gives 403 `soap_action_mismatch` (POL-6). This step runs before the token check, so such a deny entry has no `caller`.
5. **Public rules.** If an allow rule with `public: true` matches and no deny rule without `require` matches, the request is allowed as `anonymous`, and any token it carries is not validated (IDN-7). It is never forwarded with `Authorization` (RTE-4).
6. **Token.** Only one `Authorization: Bearer` header is read (IDN-10). The checks run in this order: a well-formed signed JWT; an allowed algorithm (RS256, RS384, RS512, PS256, ES256, ES384; IDN-4); the issuer chosen by exact match of the token's `iss` with each issuer's discovery `issuer` value (IDN-11); the signature with that issuer's keys only, with one key refresh for an unknown key ID (IDN-2); `exp` and `nbf` with the configured clock skew (IDN-3); the audience. Each failure is a 401 with its own reason and a `WWW-Authenticate: Bearer` header with no parameters (RTE-14), except 503 `issuer_unavailable` while the matching issuer has not loaded: no loaded issuer matches the token's `iss` and at least one issuer has not loaded yet (IDN-11, OPS-6). Claims are then read through the issuer's claims mapping (IDN-6): subject `sub`; client `azp`, then `appid`, then `client_id`; roles `roles`; scopes `scp`, then `scope`. A string of roles or scopes is split on spaces.
7. **Rules.** The rules whose match fields fit and whose `require` the caller meets are collected. Any deny gives 403 `explicit_deny`. Otherwise the first allow in file order allows the request. Otherwise 403 `no_matching_rule` (POL-2, POL-3, POL-5).
8. **Decision entry.** Every main-port request gets exactly one `decision` entry, allow or deny (section 7.7). An allow waits until its entry is written; if the writer refuses it, the answer is 503 `audit_unavailable` and nothing is forwarded (AUD-9). A deny is answered without waiting.
9. **Forward.** YARP sends the request to the route's `upstream` with the same method, the same path that was matched, and the query string as the caller sent it. Hop-by-hop headers, `Authorization` (unless the route sets `forward_token: true`), method and URL override headers, the client IP headers (`Forwarded`, `X-Real-IP`, `True-Client-IP`, `X-Client-IP`, `CF-Connecting-IP`) and any incoming `X-Gravenward-*` header are removed. `X-Forwarded-For`, `-Proto` and `-Host` are set by the trusted-proxy rule: when the connecting peer is in `GRAVENWARD_TRUSTED_PROXIES`, this hop's values are appended to what it sent; otherwise they replace what the caller sent. Every other header whose name, with `_` and `.` read as `-`, starts with `X-Forwarded-` is removed, and so are other spellings of the three such as `X_Forwarded_For`: only the hyphen spellings are read from a trusted proxy (RTE-6). The gateway then sets `Host` to the upstream's host, and `X-Gravenward-Subject`, `X-Gravenward-Client` and `X-Gravenward-Request-Id` (RTE-3 to RTE-6, RTE-12, RTE-13, RTE-19). HTTPS upstreams can trust a CA file, and there is no setting to turn certificate checks off (RTE-7). Timeouts and body limits are per route (RTE-8, RTE-9, RTE-17, RTE-18). Responses are streamed, not buffered.
10. **Completion entry.** After the response has ended, a forwarded request gets a `completion` entry with `upstream_status`, `duration_ms` and a reason such as `allowed`, `upstream_timeout` or `client_aborted` (section 7.7).

Any internal fault in token checks, policy evaluation or audit writing ends in a deny, never an allow (NFR-2). Errors use one JSON shape, `{"error": "<reason_code>", "request_id": "<id>"}`, with no rule details (RTE-11). The reason codes and their status codes are in section 7.4.

## The audit writer

The audit writer (`Gravenward.Audit/Writing/AuditWriter.cs`) is the only code that writes the log (AUD-8).

- **Queue.** Entries go into one bounded queue of 10,000 entries, and one writer task writes them in order. A full queue counts as "cannot write": allowed requests get 503 `audit_unavailable` and readiness turns false, until a write succeeds and the queue is below half full. Once the queue is 90% full, deny entries are dropped instead of queued, so that denies cannot crowd out allowed requests, and the count is written later in one `denies_dropped` entry (section 7.5, section 7.7).
- **Chain.** Each entry has `seq` (one more than the last), `prev_hash` (the last entry's `hash`) and its own `hash`, the SHA-256 of the entry's RFC 8785 canonical JSON without `hash` (AUD-3, AUD-4, section 7.3). Each line is exactly that canonical form. [audit-format.md](audit-format.md) has the format with test vectors.
- **Written, then synced.** An allow's entry is handed to the operating system (the writer's buffers are flushed) before the request is forwarded, so a gateway crash alone loses nothing. Entries are forced to disk (fsync) in batches at most 1 second after being written, and at rotation and shutdown. A machine crash or power loss can lose up to about 1 second of entries (AUD-10, section 7.6).
- **Files.** Files are `audit-000001.jsonl`, `audit-000002.jsonl` and so on, opened in append mode. A file rotates at `GRAVENWARD_AUDIT_ROTATE_MB` (default 100 MiB), and the new file starts with `file_rotated`, which links to the old file's last hash (AUD-7).
- **Recovery.** At startup a partly written last line is moved to a `.partial` file and recorded in `chain_recovered` (AUD-12). After a failed write or fsync, the writer refuses every append and the gateway reports not ready; every 5 seconds the writer reruns the startup recovery. After a failed fsync it writes `chain_recovered` with `reason: "fsync_failed"` and `last_synced_seq` (section 7.6). The writer also creates and removes `.gravenward-write-check` every 5 seconds, to notice a folder that turned read-only while idle.
- **Lock.** The writer holds an exclusive operating-system lock on `gravenward.lock` for its whole run, and stays not ready until it has it (AUD-13). This keeps a second process on the same host out of the folder.
- **Owner record.** Operating-system locks do not reliably reach across SMB clients, such as two hosts on one Azure Files share. So the writer also keeps `gravenward.owner`: its boot ID and a counter it raises every 5 seconds, each write forced to disk. A starting gateway that finds another boot ID's record waits until the record has not changed for 30 seconds by its own clock, writes its own record, waits 10 seconds and reads it back, and opens the chain only if the record is still its own. A holder that finds another boot ID in the record stops writing at once and reports not ready. A clean stop removes the record. After a crash the next start waits about 40 seconds (section 7.5). [deploy/azure/README.md](../deploy/azure/README.md#audit-lock-on-azure-files) describes the tests of this on SMB mounts.

The full startup rules (restart, missing pieces, an unfinished first start, taking the folder again) are in section 7.5.

## Anchoring

An anchor is a checkpoint, the `seq`, `hash` and `ts` of one entry with the instance ID and gateway version (ANC-2), sent to a system separate from the audit folder. The anchor service (`Gravenward.Gateway/Anchoring/AnchorService.cs`):

- anchors only the newest entry already forced to disk, so a crash cannot make a real anchor look like tampering (ANC-6);
- sends an anchor at startup once `gateway_start` is on disk, every `GRAVENWARD_ANCHOR_INTERVAL_S` seconds (1 to 300, default 300), once 10,000 entries have been synced since the last one, and at a clean stop, where the last anchor names `gateway_stop` (ANC-1, OPS-3);
- records each new anchor in an `anchor_emitted` entry (ANC-4); an interval with nothing new sends the last anchor again without a new entry (ANC-5);
- sends anchors as OpenTelemetry log records with the event name `gravenward.audit.anchor`, the fixed body `gravenward.audit.anchor`, and the attributes `instance_id`, `seq`, `hash`, `ts` and `gateway_version` (ANC-3, section 7.9);
- uses a bounded export queue of 2,048 anchors off the request path; export failures and dropped anchors are counted in a metric and never block traffic (ANC-5).

With no `OTEL_EXPORTER_OTLP_ENDPOINT`, or with `OTEL_SDK_DISABLED=true`, no anchors are sent and the gateway logs a warning at startup that anchoring is off. Anchors are not signed in v1 (ANC-7); the [threat model](threat-model.md#anchors-are-not-signed) explains what that means.

`gravenward verify --anchors <file>` compares a chain with anchors exported from the monitoring system (VER-3). [deploy.md](deploy.md#exporting-anchors-and-running-verify) shows how.

## Telemetry

One OTLP endpoint and protocol carry everything: anchors, traces, metrics and operating logs (section 8). There are no per-signal settings in v1.

- **Traces (TEL-1).** One server span per main-port request, named `{method} {route_id}`, which continues a valid incoming `traceparent`, and a client span for the call to the older system, whose context is passed on in `traceparent`. Spans carry the request ID, route, decision, reason, rule, issuer and SOAP operation, never the path, query, token or body.
- **Metrics (TEL-2).** Meter `Gravenward.Gateway`: `gravenward.requests`, `gravenward.request.duration`, `gravenward.upstream.duration`, `gravenward.audit.write.duration`, `gravenward.audit.write.failures`, `gravenward.audit.queue.length`, `gravenward.audit.disk.available`, `gravenward.audit.anchor.export_failures`, `gravenward.audit.denies_dropped` and `gravenward.issuer.key_refresh.failures`.
- **Operating logs (TEL-3).** One JSON object per line on the console, with `ts`, `level`, `category`, `event`, `message` and, for an error, only the exception's type name. The same records go over OTLP when export is on. These logs are separate from the audit log.
- **Off (TEL-4).** Without an endpoint, or with `OTEL_SDK_DISABLED=true`, nothing is exported and the gateway works the same. The audit log does not change with export on or off: its `trace_id` comes only from a valid incoming `traceparent`.

Tokens, bodies, query values and cookies never appear in telemetry, the audit log or the console (IDN-8, AUD-11).

## The health port

The health endpoints listen on their own port, `GRAVENWARD_HEALTH_LISTEN` (default `0.0.0.0:8081`), which must differ from the main port (OPS-2). A request is a health request only if it arrived on that port, so no route on the main port can reach them.

| Path | Answer |
|---|---|
| `/healthz/live` | 200 `{"status":"live"}` while the process runs |
| `/healthz/ready` | 200 `{"status":"ready"}` when the policy is loaded, the audit writer holds the lock and the owner record and can write, and every issuer has loaded once; otherwise 503 `{"status":"not_ready"}` |
| Any other path | 404 `no_route` |

Requests on the health port get no audit entries (section 7.7). Keep the port off any public ingress: the Azure template exposes only port 8080 ([azure-secure-defaults.md](azure-secure-defaults.md)).

## Shutdown

On SIGTERM the gateway stops taking new requests, gives requests in flight up to 30 seconds, records any still running as `shutdown_aborted`, writes `gateway_stop`, forces the log to disk, sends the last anchor (at most 5 seconds for the export) and exits (OPS-3, section 7.7, section 7.9). Give the platform a grace period longer than that: Compose and the Azure template use 60 seconds.
