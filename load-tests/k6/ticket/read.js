import exec from 'k6/execution';
import { env } from '../lib/config.js';
import { request } from '../lib/http.js';
import { capacityProfile } from '../lib/metrics.js';
import { ticketHeaders } from '../lib/ticket.js';

const fixtureProfile = env('TICKET_HOT_DEPARTMENT_ID') ? 'hot-department' : 'ticket-pool';

export const { options, handleSummary } = capacityProfile(
  ['/tickets/list', '/tickets/get', '/tickets/status-history'], { p95: 300, p99: 1000, fixtureProfile },
);

export function setup() {
  const configured = env('TICKET_READ_FIXTURES');
  const fixtures = configured
    ? configured.split(',').map(pair => pair.trim().split(':'))
    : env('TICKET_IDS', env('TICKET_ID')).split(/[\s,;]+/).filter(Boolean).map(id => [id, env('DEPARTMENT_ID')]);
  if (fixtures.length === 0 || (configured && fixtures.some(pair => pair.length !== 2 || !pair[0] || !pair[1]))) {
    throw new Error('Set TICKET_READ_FIXTURES=ticket_id:department_id,... or TICKET_IDS');
  }

  const hotDepartment = env('TICKET_HOT_DEPARTMENT_ID');
  const selected = hotDepartment ? fixtures.filter(([, department]) => department === hotDepartment) : fixtures;
  if (selected.length === 0) throw new Error('TICKET_HOT_DEPARTMENT_ID has no matching tickets');
  return selected;
}

export function workload(fixtures) {
  const iteration = exec.scenario.iterationInTest;
  const selector = iteration % 10;
  // Advance the fixture on every iteration without locking a route to the same subset.
  const [ticketID, departmentID] = fixtures[(iteration + Math.floor(iteration / 10)) % fixtures.length];
  const headers = ticketHeaders();
  if (selector < 6) {
    const body = { limit: 50, sort_by: 'created_at', sort_order: 'desc' };
    if (departmentID) body.department_id = departmentID;
    request('POST', '/tickets/list', body, headers);
  } else if (selector < 9) {
    request('POST', '/tickets/get', { ticket_id: ticketID }, headers);
  } else {
    request('POST', '/tickets/status-history', { ticket_id: ticketID, limit: 50 }, headers);
  }
}
