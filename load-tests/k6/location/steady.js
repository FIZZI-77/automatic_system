import { sleep } from 'k6';
import { randomBytes } from 'k6/crypto';
import exec from 'k6/execution';
import { env, requireEnv } from '../lib/config.js';
import { authToken } from '../lib/auth.js';
import { request, jsonHeaders, responseJSON } from '../lib/http.js';
import { capacityProfile, recordOperation } from '../lib/metrics.js';

const recordPath = '/locations/record';
const historyProbe = 'gps_history_visibility';
const verifyEvery = Number(env('GPS_VERIFY_EVERY', '100'));

const fixtureProfile = env('GPS_HOT_BRIGADE_ID') ? 'hot-brigade' : (env('GPS_TARGETS') ? 'vehicle-pool' : 'single-vehicle');

export const { options, handleSummary } = capacityProfile([recordPath, historyProbe], { p95: 20, p99: 50, fixtureProfile });

export function setup() {
  if (!Number.isSafeInteger(verifyEvery) || verifyEvery < 1) throw new Error('GPS_VERIFY_EVERY must be a positive integer');
  const configured = env('GPS_TARGETS');
  const targets = configured
    ? configured.split(',').map(pair => pair.trim().split(':'))
    : [[requireEnv('VEHICLE_ID'), requireEnv('BRIGADE_ID')]];
  if (targets.some(pair => pair.length !== 2 || !pair[0] || !pair[1])) {
    throw new Error('GPS_TARGETS must contain vehicle_id:brigade_id pairs');
  }
  const hotBrigade = env('GPS_HOT_BRIGADE_ID');
  const selected = hotBrigade ? targets.filter(([, brigade]) => brigade === hotBrigade) : targets;
  if (selected.length === 0) throw new Error('GPS_HOT_BRIGADE_ID has no matching vehicles');
  return { token: authToken(), targets: selected };
}

function randomUUID() {
  const bytes = new Uint8Array(randomBytes(16));
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  const hex = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function verifyHistory(point, timestamp, token) {
  const started = Date.now();
  // History is written asynchronously. Limit the query to the timestamp of this point.
  const body = {
    brigade_id: point.brigade_id, from: new Date(timestamp).toISOString(),
    to: new Date(timestamp + 1).toISOString(), limit: 1000,
  };
  let visible = false;
  const params = jsonHeaders(token);
  params.tags = { work: 'support' };
  params.timeout = '500ms';
  while (!visible && Date.now() - started < 6500) {
    const result = request('POST', '/locations/history', body, params);
    const data = result.status === 200 ? responseJSON(result) : null;
    visible = Boolean(data && Array.isArray(data.positions) && data.positions.some(position =>
      position.event_id === point.event_id && position.vehicle_id === point.vehicle_id,
    ));
    if (!visible) sleep(0.25);
  }
  recordOperation(historyProbe, Date.now() - started, visible, true);
}

export function workload(data) {
  const iteration = exec.scenario.iterationInTest;
  const [vehicle, brigade] = data.targets[(iteration + Math.floor(iteration / verifyEvery)) % data.targets.length];
  const timestamp = Date.now();
  const point = {
    event_id: randomUUID(), event_version: 1, occurred_at: new Date(timestamp).toISOString(),
    device_id: `k6-${vehicle}`, vehicle_id: vehicle, brigade_id: brigade,
    sequence: timestamp * 4096 + iteration % 4096,
    latitude: 55.75, longitude: 37.61, speed_kmh: 20, heading: 90, accuracy_meters: 5, simulated: true,
  };
  let accepted = false;
  request('POST', recordPath, point, jsonHeaders(data.token), response => {
    const result = responseJSON(response);
    accepted = Boolean(response.status === 201 && result && result.duplicate === false &&
      result.position && result.position.event_id === point.event_id);
    return accepted;
  });
  if (accepted && exec.scenario.name.startsWith('measure_') && iteration % verifyEvery === 0) {
    verifyHistory(point, timestamp, data.token);
  }
}
