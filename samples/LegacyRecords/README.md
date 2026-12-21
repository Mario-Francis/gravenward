# LegacyRecords

A small sample REST service that plays an older member-records system behind the gateway (route `records-rest` in the example policy). It has no access control of its own, keeps fake data in memory, and never logs request bodies, headers or query values.

## Endpoints

- `GET /api/records/health` returns `{"status":"ok"}`.
- `GET /api/records` lists records. `GET /api/records/{id}` returns one record or 404.
- `POST /api/records` with `{"name":"...","type":"..."}` creates a record (201 with `Location`).
- `DELETE /api/records/{id}` returns 204, or 404 if the record does not exist.
- `GET /api/records/slow?delay_ms=N` waits N ms, then returns `{"waited_ms":N}`. Default 35000 (longer than the gateway's 30 s timeout), allowed 0 to 120000.
- Any method on `/api/records/echo` or `/api/records/echo/...` returns what it received as JSON: `method`, `path`, `raw_target`, `query_string`, `headers`, `body`, `body_length` and `body_sha256`. Any content type is accepted; bodies over 16 MB get 413.

## Run with Docker

From the repo root:

```sh
docker build -f samples/LegacyRecords/Dockerfile -t legacy-records .
docker run -p 8080:8080 legacy-records
```
