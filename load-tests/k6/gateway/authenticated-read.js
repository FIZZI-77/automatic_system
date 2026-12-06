import { capacityProfile } from '../lib/metrics.js';
import { authToken } from '../lib/auth.js';
import { request, jsonHeaders } from '../lib/http.js';
export const { options, handleSummary } = capacityProfile(['/auth/me']);
export function setup() { return { token: authToken() }; }
export function workload(data) { request('GET', '/auth/me', null, jsonHeaders(data.token)); }
