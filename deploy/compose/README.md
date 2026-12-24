# Compose demo stack

A local demo of Gravenward on Docker Compose (NFR-7): the gateway, built from the repository's `Dockerfile`, in front of the two sample services, with Keycloak as the identity provider and an OpenTelemetry Collector. CI runs the Compose test suite (`tests/integration/Gravenward.ComposeTests`) against this stack.

**Everything here is for a local demo only.** Every password, client secret and certificate is a throwaway test value, Keycloak runs in development mode over plain HTTP, and the gateway is started with `GRAVENWARD_ALLOW_HTTP_ISSUERS=true`, which it warns about at startup (IDN-12). Never reuse any of it.

## Run it

Requires Docker with Compose v2. From the repository root:

```sh
docker compose -f deploy/compose/compose.yaml up -d --build
curl -s http://127.0.0.1:8081/healthz/ready     # {"status":"ready"} once the gateway has Keycloak's keys
curl -s http://127.0.0.1:8080/api/records/health
```

Stop it with `docker compose -f deploy/compose/compose.yaml down`. To start again from nothing (a new audit chain, a new throwaway CA and a fresh Keycloak), remove the volumes too:

```sh
docker compose -f deploy/compose/compose.yaml down -v
```

## Services and ports

Only these ports are published, and only on `127.0.0.1`:

| Port | What |
|---|---|
| 8080 | The gateway's main port: routes `/PermitService.asmx` (LegacyPermits, SOAP) and `/api/records` (LegacyRecords, REST) |
| 8081 | The gateway's health port: `/healthz/live` and `/healthz/ready` (OPS-2) |
| 8180 | Keycloak, realm `county`. Admin console at `http://127.0.0.1:8180/admin`, user `demo-admin`, password `demo-only-admin-password` |

Inside the Compose network:

- `certs` runs once before the gateway and LegacyPermits, then exits. It makes a throwaway CA (ECDSA P-256, 30 days) and a server certificate for `legacy-permits` signed by it, unless the volumes already hold a pair that verifies and has more than a day left. The CA's certificate goes to the `permits-ca` volume, which the gateway mounts read-only at `/etc/gravenward/ca` and the policy names as the route's `upstream_ca_file` (RTE-7); the server certificate and key go to `permits-tls`, which LegacyPermits mounts read-only. The CA's private key is only ever in memory, and no key is in the repository or an image. The tool is `tests/tools/Gravenward.DemoCerts`. The gateway and LegacyPermits read the certificates when they start, so once a pair has been renewed (when a stack is started again with a day or less left, about 29 days after it was made), recreate both, which runs `certs` again first: `docker compose -f deploy/compose/compose.yaml up -d --force-recreate legacy-permits gateway`. Or start again from nothing with `down -v`.
- `legacy-permits` answers SOAP over HTTPS on 8443 (and HTTP on 8080, which the policy does not use).
- `legacy-records` answers REST over HTTP on 8080.
- `keycloak` imports `keycloak/county-realm.json` at startup. `KC_HOSTNAME` is `http://keycloak:8080`, so every token's `iss` is `http://keycloak:8080/realms/county`, the policy's issuer authority, also for tokens fetched from the host on port 8180 (IDN-11). `KC_HOSTNAME_ADMIN` is `http://127.0.0.1:8180`, so that the admin console and its sign-in stay on the address the host reaches.
- `otel-collector` receives the gateway's traces, metrics, operating logs and audit anchors over OTLP and prints them: `docker compose -f deploy/compose/compose.yaml logs -f otel-collector`.
- `gateway` runs as the image's non-root user (UID 1654) with a read-only root file system, no capabilities and no privilege gain (NFR-5). It writes only to the `gateway-audit` volume, its audit folder. The audit log rotates at 1 MiB here, so that a short run shows rotation (AUD-7). Its policy is `policy.yaml`.

## Users and clients (realm `county`)

| User | Password | Realm role |
|---|---|---|
| `demo-contractor` | `demo-only-contractor-password` | `ContractorPortal` |
| `demo-vendor` | `demo-only-vendor-password` | `VendorSupport` |
| `demo-supervisor` | `demo-only-supervisor-password` | `PermitsSupervisor` |

| Client | Kind | Use in the demo |
|---|---|---|
| `permits-portal` | public, **password grant: local demo only** | User tokens from a script. The password grant sends the user's password to the client; never use it outside this demo. |
| `permits-sync-app` | confidential, client credentials, secret `demo-only-permits-sync-app-secret` | Allowed `GetPermit` by its client ID (rule `integration-read`) |
| `records-reader` | confidential, client credentials, secret `demo-only-records-reader-secret` | Has the `records.read` scope (rule `read-records`) |
| `records-tool` | confidential, client credentials, secret `demo-only-records-tool-secret` | No `permits-gateway` audience, so the gateway answers 401 `wrong_audience` |

Every client but `records-tool` puts `permits-gateway` in the token's audience, and every client puts the user's realm roles in a `roles` claim.

A user token, then an allowed SOAP call (with `curl` and `jq`):

```sh
token=$(curl -s http://127.0.0.1:8180/realms/county/protocol/openid-connect/token \
  -d grant_type=password -d client_id=permits-portal -d scope=openid \
  -d username=demo-contractor -d password=demo-only-contractor-password | jq -r .access_token)

curl -s http://127.0.0.1:8080/PermitService.asmx -H "Authorization: Bearer $token" \
  -H 'Content-Type: text/xml; charset=utf-8' \
  -H 'SOAPAction: "urn:gravenward:samples:legacy-permits/GetPermitStatus"' \
  -d '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetPermitStatus xmlns="urn:gravenward:samples:legacy-permits"><PermitId>P-1001</PermitId></GetPermitStatus></soap:Body></soap:Envelope>'
```

With the same token, `GetPermit` gives 403 `no_matching_rule` (the contractor has no `VendorSupport` role), `DeletePermit` gives 403 `explicit_deny` (rule `no-delete-for-apps`), and a `SOAPAction` that names another operation than the Body gives 403 `soap_action_mismatch` (POL-6).

## The audit log

The gateway's audit folder is the `gateway-audit` volume. Beside the log files it holds `instance_id`, `gravenward.lock` and, while the gateway runs, the owner record `gravenward.owner` (AUD-13, section 7.5), which a clean stop removes; never delete it while the gateway runs. A gateway that was killed (`docker compose kill`, or a stop past its 60 s grace period) leaves it, and the next start is then ready only about 40 s later, once the record has gone stale. To check the folder with the CLI that is in the gateway image, stop the gateway first, so that the copy is not taken in the middle of a write:

```sh
docker compose -f deploy/compose/compose.yaml stop gateway
docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T --entrypoint dotnet gateway \
  /app/cli/gravenward.dll verify /var/lib/gravenward/audit
docker compose -f deploy/compose/compose.yaml cp gateway:/var/lib/gravenward/audit/. /tmp/gravenward-audit
```

The anchors are in the collector's output (event `gravenward.audit.anchor`).

[docs/deploy.md](../../docs/deploy.md) covers the image outside this stack, log retention, starting a new audit chain on purpose and checking a chain against exported anchors.
