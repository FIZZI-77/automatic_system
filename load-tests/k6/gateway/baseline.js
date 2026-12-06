import { capacityProfile } from '../lib/metrics.js';
import { request, jsonHeaders } from '../lib/http.js';
export const { options, handleSummary } = capacityProfile(['/.well-known/jwks.json'], { insecureSkipTLSVerify: true });
export function workload() { request('GET', '/.well-known/jwks.json', null, jsonHeaders('')); }
