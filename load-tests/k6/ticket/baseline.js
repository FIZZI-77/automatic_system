import { capacityProfile } from '../lib/metrics.js';
import { request } from '../lib/http.js';

export const { options, handleSummary } = capacityProfile(['/health'], { p95: 300, p99: 1000 });
export function workload() {
  request('GET', '/health', null, { tags: { endpoint_type: 'baseline' } });
}
