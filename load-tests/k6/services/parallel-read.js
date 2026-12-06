import { capacityProfile } from '../lib/metrics.js';
import { requireEnv } from '../lib/config.js';
import { authToken } from '../lib/auth.js';
import { request, jsonHeaders } from '../lib/http.js';

const services = [
  'auth', 'ticket', 'file', 'sla', 'notification', 'audit', 'analytics',
  'report', 'asset', 'department', 'brigade', 'location', 'routing',
  'dispatch', 'profile',
];

const operations = [
  '/auth/me', '/tickets/list', '/files/list', '/sla/rules/list', '/notifications/list',
  '/audit/list', '/analytics/tickets/overview', '/reports/list', '/assets/list',
  '/departments/list', '/brigades/list', '/locations/current-batch', '/routing/list',
  '/dispatch/list', '/user-profiles/list',
];
export const { options, handleSummary } = capacityProfile(operations, { groups: services, p95: 1000, p99: 2000 });

export function setup() {
  return {
    token: authToken(),
    ticket: requireEnv('TICKET_ID'),
    brigade: requireEnv('BRIGADE_ID'),
  };
}

function params(data, service) {
  const result = jsonHeaders(data.token);
  result.tags = { service };
  return result;
}

function post(data, service, path, body = { limit: 20 }) {
  request('POST', path, body, params(data, service));
}

export function authWorkload(data) { request('GET', '/auth/me', null, params(data, 'auth')); }
export function ticketWorkload(data) { post(data, 'ticket', '/tickets/list'); }
export function fileWorkload(data) { post(data, 'file', '/files/list', { resource_type: 'ticket', resource_id: data.ticket }); }
export function slaWorkload(data) { post(data, 'sla', '/sla/rules/list'); }
export function notificationWorkload(data) { post(data, 'notification', '/notifications/list'); }
export function auditWorkload(data) { post(data, 'audit', '/audit/list'); }
export function analyticsWorkload(data) { post(data, 'analytics', '/analytics/tickets/overview', {}); }
export function reportWorkload(data) { post(data, 'report', '/reports/list'); }
export function assetWorkload(data) { post(data, 'asset', '/assets/list'); }
export function departmentWorkload(data) { post(data, 'department', '/departments/list'); }
export function brigadeWorkload(data) { post(data, 'brigade', '/brigades/list'); }
export function locationWorkload(data) { post(data, 'location', '/locations/current-batch', { brigade_ids: [data.brigade], allow_stale: true }); }
export function routingWorkload(data) { post(data, 'routing', '/routing/list'); }
export function dispatchWorkload(data) { post(data, 'dispatch', '/dispatch/list'); }
export function profileWorkload(data) { post(data, 'profile', '/user-profiles/list'); }
