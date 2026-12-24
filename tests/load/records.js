// T24 (NFR-1, NFR-3, TST-4): one allowed, authenticated request at a constant arrival rate, for k6 (grafana/k6, an
// outside tool under AGPL-3.0, run from its own pinned image by scripts/load-test.sh; nothing of k6 is part of
// Gravenward). The same script runs twice per run: once straight at the upstream, LegacyRecords, and once through the
// gateway, which checks the token, takes the policy decision (rule read-records, scope records.read) and writes the
// decision entry before it forwards. Only TARGET_URL differs between the two.
//
// Environment (all set by scripts/load-test.sh):
//   TARGET_URL    http://legacy-records:8080/api/records/R-2001 or http://gateway:8080/api/records/R-2001
//   TOKEN_FILE    a file holding only the access token, read once at init; the token is never printed
//   SUMMARY_FILE  where handleSummary writes k6's summary data as JSON
//   RATE          requests per second (default 200)
//   WARMUP        warm-up duration (default 30s), then MEASURED (default 60s)
//
// Two scenarios of the constant-arrival-rate executor, one after the other: warmup, then measured, each at RATE.
// Every metric the driver reads is a submetric by scenario, which a threshold makes k6 keep; the thresholds always pass
// and decide nothing: scripts/load-test.py judges the run (errors and dropped iterations fail it).

import http from 'k6/http';
import { check } from 'k6';
import { Counter } from 'k6/metrics';

const targetUrl = __ENV.TARGET_URL;
const summaryFile = __ENV.SUMMARY_FILE;
const rate = parseInt(__ENV.RATE || '200', 10);
const warmup = __ENV.WARMUP || '30s';
const measured = __ENV.MEASURED || '60s';

if (!targetUrl || !__ENV.TOKEN_FILE || !summaryFile) {
  throw new Error('TARGET_URL, TOKEN_FILE and SUMMARY_FILE must be set');
}

const token = open(__ENV.TOKEN_FILE).trim();
if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) {
  throw new Error('TOKEN_FILE does not hold a compact JWT');
}

// One per request that is not a 200 with the record in its body (a status 0 for a timeout or a refused connection too).
const requestErrors = new Counter('request_errors');

const params = {
  headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
  timeout: '10s',
  // The token is never in a tag or a metric name.
  tags: { name: 'GET /api/records/R-2001' },
};

function scenario(startTime, duration) {
  return {
    executor: 'constant-arrival-rate',
    rate,
    timeUnit: '1s',
    duration,
    startTime,
    preAllocatedVUs: 50,
    maxVUs: 400,
  };
}

const always = {};
for (const name of ['warmup', 'measured']) {
  always[`http_reqs{scenario:${name}}`] = ['count>=0'];
  always[`http_req_duration{scenario:${name}}`] = ['max>=0'];
  always[`checks{scenario:${name}}`] = ['rate>=0'];
  always[`dropped_iterations{scenario:${name}}`] = ['count>=0'];
  always[`iterations{scenario:${name}}`] = ['count>=0'];
  always[`request_errors{scenario:${name}}`] = ['count>=0'];
}

export const options = {
  scenarios: {
    warmup: scenario('0s', warmup),
    measured: scenario(warmup, measured),
  },
  summaryTrendStats: ['min', 'med', 'avg', 'p(50)', 'p(95)', 'p(99)', 'max', 'count'],
  thresholds: always,
};

// Wall-clock time just before the scenarios start, so that the driver can place its docker stats samples in the
// warm-up and the measured minute.
export function setup() {
  return { started_ms: Date.now() };
}

export default function () {
  const response = http.get(targetUrl, params);
  const ok = check(response, {
    'status is 200': (r) => r.status === 200,
    'body is record R-2001': (r) => typeof r.body === 'string' && r.body.indexOf('"R-2001"') !== -1,
  });
  // Added with 0 too, so that the submetric exists in the summary of a run without errors.
  requestErrors.add(ok ? 0 : 1);
}

export function handleSummary(data) {
  const out = {};
  out[summaryFile] = JSON.stringify(data, null, 1);
  out.stdout = `k6: ${targetUrl}: summary written to ${summaryFile}\n`;
  return out;
}
