import http from 'k6/http';
import { check } from 'k6';
import { login } from '../lib/auth.js';
import { baseURL, runID } from '../lib/config.js';
import { jsonHeaders, responseJSON } from '../lib/http.js';

export const options = { vus: 1, iterations: 1, thresholds: { checks: ['rate==1'] } };

export default function () {
  const clientID = `k6-replay-${runID}`;
  const { refresh_token: token } = login(clientID);
  const body = JSON.stringify({ refresh_token: token, client_id: clientID });
  const params = jsonHeaders('');
  const first = http.post(`${baseURL}/auth/refresh`, body, params);
  const rotated = check(first, {
    'first refresh rotates the token': r => {
      const next = responseJSON(r);
      return r.status === 200 && next && Boolean(next.refresh_token) && next.refresh_token !== token;
    },
  });
  if (!rotated) return;

  params.responseCallback = http.expectedStatuses(409);
  const replay = http.post(`${baseURL}/auth/refresh`, body, params);
  check(replay, {
    'replaced refresh token is rejected': r => {
      const error = responseJSON(r);
      return r.status === 409 && error && error.code === 'INVALID_STATE';
    },
  });
}
