import { capacityProfile } from '../lib/metrics.js';
import { request } from '../lib/http.js';
import { createBody, ticketHeaders } from '../lib/ticket.js';

export const { options, handleSummary } = capacityProfile(['/tickets/create'], { p95: 300, p99: 1000 });
export function workload() { request('POST', '/tickets/create', createBody(), ticketHeaders(true)); }
