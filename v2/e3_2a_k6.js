import http from 'k6/http';
import { check } from 'k6';

const url = __ENV.TARGET_URL || 'http://envoy:8080/observations';
const token = __ENV.BEARER_TOKEN || '';

export const options = {
  vus: Number(__ENV.VUS || 1),
  duration: __ENV.DURATION || '10s',
  discardResponseBodies: true,
};

export default function () {
  const res = http.get(url, {
    headers: { Authorization: `Bearer ${token}` },
    timeout: '5s',
  });
  check(res, { 'status 200': (r) => r.status === 200 });
}

export function handleSummary(data) {
  const reqs = data.metrics.http_reqs ? data.metrics.http_reqs.values : {};
  const dur = data.metrics.http_req_duration ? data.metrics.http_req_duration.values : {};
  const fail = data.metrics.http_req_failed ? data.metrics.http_req_failed.values : {};
  const out = {
    requisicoes: reqs.count || 0,
    vazao_req_s: reqs.rate || 0,
    erros: fail.passes || 0,
    min_ms: dur.min || 0,
    p50_ms: dur.med || 0,
    p95_ms: dur['p(95)'] || 0,
    p99_ms: dur['p(99)'] || 0,
    max_ms: dur.max || 0,
  };
  return {
    stdout: 'K6_SUMMARY_JSON:' + JSON.stringify(out) + '\n',
  };
}
