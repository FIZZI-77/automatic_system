import { request, jsonHeaders, responseJSON } from './http.js';
import { requireEnv } from './config.js';
import { sleep } from 'k6';

export function login(clientID = __ENV.CLIENT_ID || 'k6', attempts = 3) {
  let status = 0;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    const params = jsonHeaders('');
    params.tags = { work: 'support' };
    const response = request('POST', '/auth/login', {
      email: requireEnv('LOAD_USER_EMAIL'), password: requireEnv('LOAD_USER_PASSWORD'), client_id: clientID,
    }, params);
    status = response.status;
    const session = status === 200 ? responseJSON(response) : null;
    if (session && session.access_token) return session;
    if (attempt < attempts) sleep(5);
  }
  throw new Error(`login failed after ${attempts} attempts: ${status}`);
}

export function authToken() {
  if (__ENV.ACCESS_TOKEN) return __ENV.ACCESS_TOKEN;
  return login().access_token;
}
