export function env(name, fallback = '') { return __ENV[name] === undefined ? fallback : __ENV[name]; }
export const baseURL = env('BASE_URL', 'http://localhost:8081').replace(/\/$/, '');
export const runID = env('K6_RUN_ID', `local-${Date.now()}`);
export const token = env('ACCESS_TOKEN');

export function requireEnv(name) {
  const value = env(name);
  if (!value) throw new Error(`${name} is required for this scenario`);
  return value;
}

export function durationSeconds(value, name) {
  const match = /^(\d+(?:\.\d+)?)(ms|s|m|h)$/.exec(value);
  if (!match || Number(match[1]) <= 0) throw new Error(`${name} must be a positive k6 duration`);
  const multipliers = { ms: 0.001, s: 1, m: 60, h: 3600 };
  return Number(match[1]) * multipliers[match[2]];
}

export function arrivalScenarios(workload = 'workload', prefix = '', vuBudget) {
  const rates = env('K6_RATES', env('K6_RATE', '10')).split(',').map(Number);
  if (new Set(rates).size !== rates.length || rates.some(rate => !Number.isSafeInteger(rate) || rate <= 0)) {
    throw new Error('K6_RATES must contain distinct positive integers');
  }
  const warmup = env('K6_WARMUP', '30s');
  const measure = env('K6_MEASUREMENT', '3m');
  const stabilize = env('K6_STABILIZATION', '15s');
  const warmupSeconds = durationSeconds(warmup, 'K6_WARMUP');
  const measurementSeconds = durationSeconds(measure, 'K6_MEASUREMENT');
  const stabilizationSeconds = durationSeconds(stabilize, 'K6_STABILIZATION');
  const phaseSeconds = warmupSeconds + measurementSeconds + stabilizationSeconds;
  const segmentSeconds = Number(env('K6_SEGMENT_SECONDS', String(phaseSeconds)));
  if (!Number.isFinite(segmentSeconds) || segmentSeconds < phaseSeconds) {
    throw new Error('K6_SEGMENT_SECONDS must fit warmup, measurement, and stabilization');
  }
  // Stabilization also gives in-flight measurement iterations time to finish.
  const measurementGrace = Math.min(10, stabilizationSeconds);
  const scenarios = {};
  rates.forEach((rate, index) => {
    const start = index * segmentSeconds;
    const stage = String(rate);
    const scenarioPrefix = prefix ? `${prefix}_` : '';
    function phase(name, duration, rate, startTime, gracefulStop = 0) {
      return {
        executor: 'constant-arrival-rate', exec: workload, rate, timeUnit: '1s',
        duration, startTime: `${Math.round(startTime * 1000)}ms`, gracefulStop: `${Math.round(gracefulStop * 1000)}ms`,
        preAllocatedVUs: vuBudget ? Math.min(vuBudget.preallocated, rate) : Math.max(2, rate),
        maxVUs: vuBudget ? vuBudget.max : Math.max(5, rate * 4),
        tags: { phase: name, load_stage: stage, run_id: runID },
      };
    }
    scenarios[`${scenarioPrefix}warmup_${index}`] = phase('warmup', warmup, rate, start);
    scenarios[`${scenarioPrefix}measure_${index}`] = phase('measurement', measure, rate, start + warmupSeconds, measurementGrace);
    scenarios[`${scenarioPrefix}stabilize_${index}`] = phase('stabilization', stabilize, Math.max(1, Math.floor(rate / 4)), start + warmupSeconds + measurementSeconds);
  });
  return scenarios;
}
