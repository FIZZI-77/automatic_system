import exec from 'k6/execution';
import { login } from '../lib/auth.js';
import { env, runID } from '../lib/config.js';
import { request, jsonHeaders, responseJSON } from '../lib/http.js';
import { capacityProfile, recordOperation } from '../lib/metrics.js';

const path = '/auth/refresh';
export const { options, handleSummary } = capacityProfile([path]);

let refreshToken;
let clientID;

export function workload() {
  if (!clientID) clientID = `${env('CLIENT_ID', 'k6')}-${runID}-${exec.vu.idInTest}`;
  if (!refreshToken) {
    try {
      refreshToken = login(clientID, 1).refresh_token;
    } catch (_) {
      // Session creation is outside refresh latency. Count the unserved iteration as a failure.
    }
    if (!refreshToken) {
      recordOperation(path, 0, false);
      return;
    }
  }

  const previous = refreshToken;
  refreshToken = null;
  request('POST', path, { refresh_token: previous, client_id: clientID }, jsonHeaders(''), response => {
    const next = responseJSON(response);
    if (response.status !== 200 || !next || !next.access_token || !next.refresh_token || next.refresh_token === previous) return false;
    refreshToken = next.refresh_token;
    return true;
  });
}
