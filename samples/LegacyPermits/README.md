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
