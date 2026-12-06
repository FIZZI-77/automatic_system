import grpc from 'k6/net/grpc';
import { sleep } from 'k6';
import { env, requireEnv } from '../lib/config.js';
import { capacityProfile, recordOperation } from '../lib/metrics.js';

const method = requireEnv('ISOLATED_LOAD_METHOD');
const address = requireEnv('ISOLATED_LOAD_ADDRESS');
const body = JSON.parse(env('ISOLATED_LOAD_BODY', '{}'));
const metadata = JSON.parse(env('ISOLATED_LOAD_METADATA', '{}'));
const expectedRows = requireEnv('ISOLATED_LOAD_ROWS');
const resultField = env('ISOLATED_LOAD_RESULT_FIELD', 'total');
const protoField = resultField.replace(/[A-Z]/g, letter => '_' + letter.toLowerCase());
const client = new grpc.Client();
client.load([requireEnv('ISOLATED_LOAD_PROTO_ROOT')], requireEnv('ISOLATED_LOAD_PROTO'));

export const { options, handleSummary } = capacityProfile([method], {
  fixtureProfile: 'isolated-synthetic',
  vuBudget: { preallocated: 96, max: 256 },
});

let connected = false;

function invoke(timeout) {
  if (!connected) {
    client.connect(address, { plaintext: true, timeout });
    connected = true;
  }
  const result = client.invoke(method, body, { metadata, timeout });
  const field = result.message?.[resultField] ?? result.message?.[protoField];
  return result.status === grpc.StatusOK && (expectedRows === 'present'
    ? typeof field === 'string' && field.length > 0
    : (Array.isArray(field) ? field.length : Number(field)) === Number(expectedRows));
}

export function setup() {
  for (let attempt = 0; attempt < 30; attempt++) {
    try {
      if (invoke('2s')) return;
    } catch {
      connected = false;
    } finally {
      if (connected) {
        client.close();
        connected = false;
      }
    }
    sleep(1);
  }
  throw new Error(`The seeded business RPC ${method} never became ready`);
}

export function workload() {
  const start = Date.now();
  let success = false;
  try {
    success = invoke('3s');
  } catch {
    if (connected) client.close();
    connected = false;
  }
  recordOperation(method, Date.now() - start, success);
}
