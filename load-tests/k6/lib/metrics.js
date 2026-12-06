import exec from 'k6/execution';
import { Gauge, Rate, Trend } from 'k6/metrics';
import { arrivalScenarios, durationSeconds, env } from './config.js';

const operationFailed = new Rate('capacity_operation_failed');
const operationDuration = new Trend('capacity_operation_duration', true);
const measurementStart = new Gauge('capacity_measurement_start');

export function recordOperation(operation, duration, succeeded, auxiliary = false) {
  const tags = { operation, work: auxiliary ? 'verification' : 'business' };
  operationFailed.add(!succeeded, tags);
  operationDuration.add(duration, tags);
  if (!auxiliary && exec.scenario) measurementStart.add(exec.scenario.startTime);
}

export function capacityProfile(operations, { p95 = 500, p99 = 1000, groups, fixtureProfile, insecureSkipTLSVerify = false, vuBudget } = {}) {
  const scenarios = groups
    ? groups.reduce((all, group) => Object.assign(all, arrivalScenarios(group + 'Workload', group, vuBudget)), {})
    : arrivalScenarios('workload', '', vuBudget);
  const seconds = durationSeconds(env('K6_MEASUREMENT', '3m'), 'K6_MEASUREMENT');
  const errorRate = Number(env('ERROR_RATE_MAX', '0.001'));
  p95 = Number(env('P95_MS', String(p95)));
  p99 = Number(env('P99_MS', String(p99)));
  const thresholds = {};
  const measurementStages = new Map();
  for (const [name, scenario] of Object.entries(scenarios)) {
    if (scenario.tags.phase !== 'measurement') continue;
    const rate = scenario.tags.load_stage;
    const names = measurementStages.get(rate) || [];
    measurementStages.set(rate, names);
    names.push(name);
    // k6's dropped samples carry the scenario tag, but can omit custom scenario tags.
    thresholds[`dropped_iterations{scenario:${name}}`] = ['count==0'];
    thresholds[`iterations{scenario:${name}}`] = ['count>=0'];
  }
  for (const rate of measurementStages.keys()) {
    const tags = `phase:measurement,load_stage:${rate}`;
    thresholds[`capacity_operation_duration{${tags},work:business}`] = [`p(95)<=${p95}`, `p(99)<=${p99}`];
    thresholds[`capacity_operation_failed{${tags},work:business}`] = [`rate<=${errorRate}`];
    thresholds[`capacity_measurement_start{${tags}}`] = ['value>=0'];
    for (const operation of operations) {
      thresholds[`capacity_operation_duration{${tags},operation:${operation}}`] = operation === 'gps_history_visibility'
        ? ['max>=0'] : [`p(95)<=${p95}`, `p(99)<=${p99}`];
      thresholds[`capacity_operation_failed{${tags},operation:${operation}}`] = [
        `rate<=${operation === 'gps_history_visibility' ? 0 : errorRate}`,
      ];
    }
  }

  return {
    options: { scenarios, thresholds, summaryTrendStats: ['avg', 'med', 'p(95)', 'p(99)', 'count'], insecureSkipTLSVerify },
    handleSummary(data) {
      const stages = Array.from(measurementStages).map(([rate, names]) => {
        const tags = `phase:measurement,load_stage:${rate}`;
        const business = operationStats(data, `${tags},work:business`, seconds);
        const start = value(data, `capacity_measurement_start{${tags}}`, 'min');
        const byOperation = {};
        for (const operation of operations) {
          const stats = operationStats(data, `${tags},operation:${operation}`, seconds);
          stats.share = operation === 'gps_history_visibility' || !business.attempts ? null : stats.attempts / business.attempts;
          byOperation[operation] = stats;
        }
        return {
          name: rate,
          measurement: true,
          fixture_profile: fixtureProfile,
          measurement_seconds: seconds,
          measurement_started_at: start > 0 ? new Date(start).toISOString() : null,
          smoke: env('K6_SMOKE') === 'true' || seconds < 60,
          target_iterations_per_second: names.reduce((sum, name) => sum + scenarios[name].rate, 0),
          completed_iterations: counterTotal(data, 'iterations', names),
          dropped_iterations: counterTotal(data, 'dropped_iterations', names),
          throughput: business.successful_per_second,
          average_latency_ms: business.average_latency_ms,
          p50_ms: business.p50_ms,
          p95_ms: business.p95_ms,
          p99_ms: business.p99_ms,
          error_rate: business.error_rate,
          operations: byOperation,
        };
      });
      const json = JSON.stringify(stages, null, 2) + '\n';
      const path = env('K6_STAGES_PATH');
      return path ? { [path]: json, stdout: `Measurement stages: ${path}\n` } : { stdout: json };
    },
  };
}

function value(data, metric, stat) {
  const entry = data.metrics[metric];
  const result = entry && entry.values && entry.values[stat];
  return Number.isFinite(result) ? result : null;
}

function counterTotal(data, metric, names) {
  const counts = names.map(name => value(data, `${metric}{scenario:${name}}`, 'count'));
  return counts.includes(null) ? null : counts.reduce((sum, count) => sum + count, 0);
}

function operationStats(data, tags, seconds) {
  const duration = `capacity_operation_duration{${tags}}`;
  const attempts = value(data, duration, 'count') || 0;
  const errorRate = attempts > 0 ? value(data, `capacity_operation_failed{${tags}}`, 'rate') : null;
  const errors = errorRate === null ? null : Math.round(attempts * errorRate);
  return {
    attempts,
    errors,
    error_rate: errorRate,
    successful_per_second: errors === null ? null : (attempts - errors) / seconds,
    average_latency_ms: attempts ? value(data, duration, 'avg') : null,
    p50_ms: attempts ? value(data, duration, 'med') : null,
    p95_ms: attempts ? value(data, duration, 'p(95)') : null,
    p99_ms: attempts ? value(data, duration, 'p(99)') : null,
  };
}
