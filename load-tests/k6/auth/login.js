import { capacityProfile } from '../lib/metrics.js';
import { requireEnv } from '../lib/config.js';
import { request, jsonHeaders } from '../lib/http.js';
export const { options, handleSummary } = capacityProfile(['/auth/login']);
export function workload() { request('POST', '/auth/login', { email: requireEnv('LOAD_USER_EMAIL'), password: requireEnv('LOAD_USER_PASSWORD'), client_id: __ENV.CLIENT_ID || 'k6' }, jsonHeaders('')); }
