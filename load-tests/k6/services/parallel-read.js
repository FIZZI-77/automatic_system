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

function callGateway(data, service, method, path, body = { limit: 20 }) {
  request(method, path, body, params(data, service));
}

export function authWorkload(data) { request('GET', '/auth/me', null, params(data, 'auth')); }
export function ticketWorkload(data) { callGateway(data, 'ticket', 'GET', '/tickets/list'); }
export function fileWorkload(data) { callGateway(data, 'file', 'GET', '/files/list', { resource_type: 'ticket', resource_id: data.ticket }); }
export function slaWorkload(data) { callGateway(data, 'sla', 'GET', '/sla/rules/list'); }
export function notificationWorkload(data) { callGateway(data, 'notification', 'GET', '/notifications/list'); }
export function auditWorkload(data) { callGateway(data, 'audit', 'GET', '/audit/list'); }
export function analyticsWorkload(data) { callGateway(data, 'analytics', 'POST', '/analytics/tickets/overview', {}); }
export function reportWorkload(data) { callGateway(data, 'report', 'GET', '/reports/list'); }
export function assetWorkload(data) { callGateway(data, 'asset', 'GET', '/assets/list'); }
export function departmentWorkload(data) { callGateway(data, 'department', 'GET', '/departments/list'); }
export function brigadeWorkload(data) { callGateway(data, 'brigade', 'GET', '/brigades/list'); }
export function locationWorkload(data) { callGateway(data, 'location', 'POST', '/locations/current-batch', { brigade_ids: [data.brigade], allow_stale: true }); }
export function routingWorkload(data) { callGateway(data, 'routing', 'GET', '/routing/list'); }
export function dispatchWorkload(data) { callGateway(data, 'dispatch', 'GET', '/dispatch/list'); }
export function profileWorkload(data) { callGateway(data, 'profile', 'GET', '/user-profiles/list'); }
