import exec from 'k6/execution';
import { requireEnv } from '../lib/config.js';
import { authToken } from '../lib/auth.js';
import { request, jsonHeaders } from '../lib/http.js';
import { capacityProfile } from '../lib/metrics.js';

const routes = [
  { method: 'GET', path: '/tickets/list', until: 35, body: () => ({ limit: 50 }) },
  { method: 'GET', path: '/brigades/list', until: 50, body: () => ({ limit: 50 }) },
  { method: 'GET', path: '/auth/me', until: 60 },
  { method: 'GET', path: '/tickets/get', until: 70, body: data => ({ ticket_id: data.ticket }) },
  { method: 'GET', path: '/locations/history', until: 80, body: data => {
    const to = new Date();
    return { brigade_id: data.brigade, from: new Date(to.getTime() - 3600000).toISOString(), to: to.toISOString(), limit: 20 };
  } },
  { method: 'GET', path: '/dispatch/preview', until: 88, body: data => ({ ticket_id: data.ticket, limit: 10 }) },
  { method: 'POST', path: '/analytics/tickets/overview', until: 92, body: () => ({}) },
  { method: 'GET', path: '/notifications/list', until: 96, body: () => ({ limit: 20 }) },
  { method: 'GET', path: '/reports/list', until: 100, body: () => ({ limit: 20 }) },
];

export const { options, handleSummary } = capacityProfile(routes.map(route => route.path));

export function setup() {
  return { token: authToken(), ticket: requireEnv('TICKET_ID'), brigade: requireEnv('BRIGADE_ID') };
}

export function workload(data) {
  // 37 is coprime to 100. Spread each block of 100 arrivals across the mix.
  const selector = (exec.scenario.iterationInTest * 37) % 100;
  const route = routes.find(item => selector < item.until);
  request(route.method, route.path, route.body ? route.body(data) : null, jsonHeaders(data.token));
}
