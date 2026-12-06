import exec from 'k6/execution';
import { capacityProfile } from '../lib/metrics.js';
import { authToken } from '../lib/auth.js';
import { request, jsonHeaders } from '../lib/http.js';
const routes = ['/analytics/tickets/overview', '/analytics/sla/summary', '/analytics/tickets/daily', '/analytics/assets/summary'];
export const { options, handleSummary } = capacityProfile(routes, { p95: 1000, p99: 2000 });
export function setup() { return { token: authToken() }; }
export function workload(data) { request('POST', routes[exec.scenario.iterationInTest % routes.length], {}, jsonHeaders(data.token)); }
