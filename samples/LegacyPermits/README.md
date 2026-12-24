# LegacyPermits sample

A fake older permits system with one SOAP endpoint, `POST /PermitService.asmx`. It has no access control: it runs whatever operation the SOAP Body names and ignores `SOAPAction`. The gateway adds the checks (POL-6). All data is fake and kept in memory.

- SOAP 1.1: `Content-Type: text/xml`. SOAP 1.2: `Content-Type: application/soap+xml`. Replies use the same version. Other content types get 415.
- Operation namespace: `urn:gravenward:samples:legacy-permits`.

## Operations

- `SubmitPermit(ApplicantName, Address, PermitType)` returns `PermitId` and `Status` (`Submitted`).
- `GetPermitStatus(PermitId)` returns `Status`.
- `GetPermit(PermitId)` returns `PermitId`, `ApplicantName`, `Address`, `PermitType`, `Status`.
- `ListPermits()` returns a list of `Permit` elements.
- `DeletePermit(PermitId)` returns `Deleted` (`true` or `false`).

Seeded permits: `P-1001`, `P-1002`, `P-1003`.

## Faults

- Unknown permit id: `GetPermit` and `GetPermitStatus` return a client fault; `DeletePermit` returns `Deleted` = `false`.
- Unknown operation, missing parameter, bad or empty XML, a DTD, or an envelope namespace that doesn't match the Content-Type: client fault.
- SOAP 1.1 faults use `soap:Client` or `soap:Server`, HTTP 500. SOAP 1.2 faults use `soap:Sender` (HTTP 400) or `soap:Receiver` (HTTP 500).
- Request bodies over 16 MB get 413.

## HTTPS (optional)

HTTP is always on, on the address the host is given (`ASPNETCORE_URLS`, `ASPNETCORE_HTTP_PORTS` or `--urls`; port 8080 in the Docker image). HTTPS is added next to it when both of these are set, so the gateway's upstream TLS checks can be tested (RTE-7):

- `LEGACY_PERMITS_HTTPS_CERT`: path to a PEM file with the server certificate first, then any intermediate certificates.
- `LEGACY_PERMITS_HTTPS_KEY`: path to a PEM file with the certificate's private key, unencrypted (PKCS#8, or SEC1 / PKCS#1).
- `LEGACY_PERMITS_HTTPS_PORT`: optional, default `8443`. `0` picks a free port.

If only one of the two paths is set, or a file can't be loaded, the service prints the reason and exits with code 1. No certificate is part of the repo or the image; the tests make throwaway ones at runtime.

In the Compose demo (`deploy/compose`) this is how LegacyPermits runs: the one-shot `certs` service makes a throwaway CA and a certificate for `legacy-permits` into a volume that LegacyPermits mounts read-only, and the gateway trusts that CA alone through the route's `upstream_ca_file`. See [deploy/compose/README.md](../../deploy/compose/README.md).

To run it on its own, a throwaway CA and server certificate with OpenSSL 3, valid for one day, in a temp folder so no key lands in the repo:

```sh
CERTS="$(mktemp -d)" && chmod 755 "$CERTS"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 1 \
  -subj "/CN=LegacyPermits Test CA" -keyout "$CERTS/ca-key.pem" -out "$CERTS/ca.pem" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 1 \
  -CA "$CERTS/ca.pem" -CAkey "$CERTS/ca-key.pem" -subj "/CN=localhost" \
  -keyout "$CERTS/server-key.pem" -out "$CERTS/server.pem" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -addext "extendedKeyUsage=serverAuth" \
  -addext "basicConstraints=CA:FALSE"
```

## Run with Docker

From the repo root:

```sh
docker build -f samples/LegacyPermits/Dockerfile -t legacy-permits .
docker run -p 8080:8080 legacy-permits
```

Example (SOAP 1.1):

```sh
curl -s http://localhost:8080/PermitService.asmx \
  -H 'Content-Type: text/xml; charset=utf-8' \
  -H 'SOAPAction: "urn:gravenward:samples:legacy-permits/GetPermit"' \
  -d '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><GetPermit xmlns="urn:gravenward:samples:legacy-permits"><PermitId>P-1001</PermitId></GetPermit></soap:Body></soap:Envelope>'
```

With HTTPS, mounting the files from above (the image is the .NET chiseled runtime image, with no shell, and runs as a non-root user, UID 1654, which must be able to read the key: for example `sudo chown 1654 "$CERTS/server-key.pem"`):

```sh
docker run -p 8080:8080 -p 8443:8443 -v "$CERTS:/certs:ro" \
  -e LEGACY_PERMITS_HTTPS_CERT=/certs/server.pem -e LEGACY_PERMITS_HTTPS_KEY=/certs/server-key.pem \
  legacy-permits
```

Then the same request works over HTTPS with `curl --cacert "$CERTS/ca.pem" https://localhost:8443/PermitService.asmx ...`.
