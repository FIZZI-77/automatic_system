import http from 'k6/http';
import { check } from 'k6';
import { baseURL, runID, token } from './config.js';
import { recordOperation } from './metrics.js';

export function jsonHeaders(accessToken = token) {
  const headers = { 'Content-Type': 'application/json', 'X-Load-Test-Run-ID': runID };
  if (__ENV.HOST_HEADER) headers.Host = __ENV.HOST_HEADER;
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  return { headers };
}

export function responseJSON(response) {
  try {
    return response.json();
  } catch (_) {
    return null;
  }
}

export function request(method, path, body = null, params = {}, validate = null) {
  const tags = params.tags || {};
  const operation = tags.operation || path;
  const requestParams = Object.assign({ timeout: '5s' }, params, { tags: Object.assign({}, tags, { operation }) });
  const response = http.request(method, `${baseURL}${path}`, body === null ? null : JSON.stringify(body), requestParams);
  const ok = check(response, {
    'operation succeeded': result => result.status >= 200 && result.status < 300 && (!validate || validate(result)),
  }, { operation });
  if (tags.work !== 'support') recordOperation(operation, response.timings.duration, ok);
  return response;
}
