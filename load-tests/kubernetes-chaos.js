import { send } from "./transport.js";
import http from "k6/http";
import exec from "k6/execution";
import { check, fail, sleep } from "k6";
import { Counter, Rate, Trend } from "k6/metrics";

const baseURL = __ENV.BASE_URL || "http://api-gateway:8081";
const requestRate = Number(__ENV.K6_RATE || "20");
const preAllocatedVUs = Number(__ENV.K6_PREALLOCATED_VUS || "30");
const maxVUs = Number(__ENV.K6_MAX_VUS || "150");
const writePercent = Number(__ENV.K6_WRITE_PERCENT || "10");

const probeBrigade = __ENV.K6_CHAOS_BRIGADE_ID;
const dispatchProbeFailures = new Rate("dispatch_probe_failed");
const dispatchProbeDuration = new Trend("dispatch_probe_duration", true);
const applicationFailures = new Rate("application_failures");
const businessDuration = new Trend("business_operation_duration", true);
const ticketsCreated = new Counter("tickets_created");

function arrivalScenario(startTime, duration, rate, phase) {
  return {
    executor: "constant-arrival-rate",
    exec: phase,
    startTime,
    duration,
    rate,
    timeUnit: "1s",
    preAllocatedVUs,
    maxVUs,
    gracefulStop: "15s",
    tags: { phase },
  };
}

export const options = {
  discardResponseBodies: true,
  summaryTrendStats: ["avg", "med", "p(95)", "p(99)", "count"],
  scenarios: {
    warmup: arrivalScenario("0s", __ENV.K6_WARMUP_DURATION || "1m", Math.max(1, Math.ceil(requestRate / 4)), "warmup"),
    baseline: arrivalScenario(__ENV.K6_BASELINE_START || "1m", __ENV.K6_BASELINE_DURATION || "2m", requestRate, "baseline"),
    chaos: arrivalScenario(__ENV.K6_CHAOS_START || "3m", __ENV.K6_CHAOS_DURATION || "4m", requestRate, "chaos"),
    recovery: arrivalScenario(__ENV.K6_RECOVERY_START || "7m", __ENV.K6_RECOVERY_DURATION || "2m", requestRate, "recovery"),
  },
  thresholds: {
    "application_failures{phase:baseline}": ["rate<0.01"],
    "application_failures{phase:chaos}": ["rate<0.15"],
    "application_failures{phase:recovery}": ["rate<0.02"],
    "http_req_duration{phase:baseline}": ["p(95)<1000", "p(99)<2000"],
    "http_req_duration{phase:chaos}": ["p(95)<3000", "p(99)<5000"],
    "http_req_duration{phase:recovery}": ["p(95)<1500", "p(99)<3000"],
    "dropped_iterations": ["count<25"],
  },
};

if (probeBrigade) {
  options.scenarios.dispatch_probe = {
    executor: "constant-vus", exec: "dispatchProbe", vus: 1,
    duration: __ENV.K6_CHAOS_PROBE_DURATION || "9m", gracefulStop: "30s",
  };
  options.thresholds.dispatch_probe_failed = ["rate<1"];
}

function parseJSON(response, operation) {
  try {
    return response.json();
  } catch (error) {
    fail(`${operation}: invalid JSON: ${error}`);
  }
}

function login(email, password, clientID) {
  const response = http.post(`${baseURL}/auth/login`, JSON.stringify({
    email,
    password,
    client_id: clientID,
  }), {
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "10.250.0.1" },
    responseType: "text",
    responseCallback: http.expectedStatuses(200),
    tags: { operation: "auth_login", phase: "setup" },
  });
  if (!check(response, { [`${clientID} login succeeds`]: (result) => result.status === 200 })) {
    fail(`${clientID} login failed: ${response.status} ${response.body}`);
  }
  return parseJSON(response, "auth/login").access_token;
}

function jsonHeaders(token) {
  const thirdOctet = Math.floor((__VU - 1) / 250) % 250;
  const fourthOctet = ((__VU - 1) % 250) + 1;
  return {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
    "X-Forwarded-For": `10.200.${thirdOctet}.${fourthOctet}`,
  };
}

function callGateway(method, path, body, token, phase, expectedStatus, operation) {
  const response = send(method, `${baseURL}${path}`, body, {
    headers: jsonHeaders(token),
    responseType: phase === "setup" ? "text" : "none",
    responseCallback: http.expectedStatuses(expectedStatus),
    tags: { operation, phase },
    timeout: "10s",
  });
  const succeeded = response.status === expectedStatus;
  check(response, { [`${operation} ${expectedStatus}`]: () => succeeded }, { phase });
  applicationFailures.add(!succeeded, { phase, operation });
  return response;
}

export function setup() {
  const password = __ENV.K6_DEMO_PASSWORD;

  if (!password) {
    fail("K6_DEMO_PASSWORD is required");
  }

  const residentToken = login(__ENV.K6_RESIDENT_EMAIL || "demo.user@city.local", password, "k6-resident");
  const adminToken = login(__ENV.K6_ADMIN_EMAIL || "demo.admin@city.local", password, "k6-admin");

  const departments = callGateway("GET", "/departments/list", { limit: 100, offset: 0 }, residentToken, "setup", 200, "departments_list");
  const categories = callGateway("GET", "/ticket-categories/list", { only_active: true, limit: 100, offset: 0 }, residentToken, "setup", 200, "categories_list");
  const departmentList = parseJSON(departments, "departments/list").departments || [];
  const categoryList = parseJSON(categories, "ticket-categories/list").categories || [];
  const department = departmentList[0];
  const category = categoryList[0];
  if (!department || !department.id || !category || !category.id) {
    fail("Kubernetes load fixtures are missing. Run scripts/seed-demo-data.ps1 first.");
  }

  if (probeBrigade && (!__ENV.K6_CHAOS_DEPARTMENT_ID || !__ENV.K6_CHAOS_CATEGORY_ID)) {
    fail("K6_CHAOS_DEPARTMENT_ID and K6_CHAOS_CATEGORY_ID are required for the dispatch probe");
  }

  return {
    runID: __ENV.K6_RUN_ID || `k6-chaos-${Date.now()}`,
    probeDepartment: __ENV.K6_CHAOS_DEPARTMENT_ID,
    probeCategory: __ENV.K6_CHAOS_CATEGORY_ID,
    residentToken,
    adminToken,
    departmentID: department.id,
    categoryID: category.id,
  };
}

function workload(data, phase) {
  const startedAt = Date.now();
  const iteration = __ITER + __VU;
  const residentHeaders = jsonHeaders(data.residentToken);

  const requests = [
    ["GET", `${baseURL}/health`, null, {
      responseCallback: http.expectedStatuses(200),
      tags: { operation: "health", phase },
    }],
    ["GET", `${baseURL}/tickets/list?limit=20&offset=0`, null, {
      headers: residentHeaders,
      responseCallback: http.expectedStatuses(200),
      tags: { operation: "tickets_list", phase },
    }],
    ["GET", `${baseURL}/departments/list?limit=20&offset=0`, null, {
      headers: residentHeaders,
      responseCallback: http.expectedStatuses(200),
      tags: { operation: "departments_list", phase },
    }],
    ["GET", `${baseURL}/ticket-categories/list?only_active=true&limit=20&offset=0`, null, {
      headers: residentHeaders,
      responseCallback: http.expectedStatuses(200),
      tags: { operation: "categories_list", phase },
    }],
  ];

  const names = ["health", "tickets_list", "departments_list", "categories_list"];
  if (iteration % 50 === 0) {
    requests.push(["GET", `${baseURL}/auth/me`, null, {
      headers: residentHeaders,
      responseCallback: http.expectedStatuses(200),
      tags: { operation: "auth_me", phase },
    }]);
    names.push("auth_me");
  }

  const responses = http.batch(requests);

  responses.forEach((response, index) => {
    const succeeded = response.status === 200;
    check(response, { [`${names[index]} succeeds`]: () => succeeded }, { phase });
    applicationFailures.add(!succeeded, { phase, operation: names[index] });
  });

  if (iteration % 20 === 0) {
    const unauthorized = http.get(`${baseURL}/auth/me`, {
      responseCallback: http.expectedStatuses(401),
      tags: { operation: "auth_me_unauthorized", phase },
    });
    const succeeded = unauthorized.status === 401;
    check(unauthorized, { "unauthorized request rejected": () => succeeded }, { phase });
    applicationFailures.add(!succeeded, { phase, operation: "auth_me_unauthorized" });
  }

  if (iteration % 100 < writePercent) {
    const unique = `${__VU}-${__ITER}-${Date.now()}`;
    const response = callGateway("POST", "/tickets/create", {
      department_id: data.departmentID,
      category_id: data.categoryID,
      title: `k6 Kubernetes ${phase} ${unique}`,
      description: "Load and chaos test request",
      priority: "MEDIUM",
      address: "Москва, Тверская улица, 1",
      latitude: 55.757393,
      longitude: 37.613218,
    }, data.residentToken, phase, 201, "tickets_create");
    if (response.status === 201) {
      ticketsCreated.add(1, { phase });
    }
  }

  businessDuration.add(Date.now() - startedAt, { phase });
  sleep(0.1 + Math.random() * 0.4);
}

export function warmup(data) {
  if (exec.scenario.iterationInTest === 0) {
    console.log(`chaos-load-start ${new Date(exec.scenario.startTime).toISOString()}`);
  }
  workload(data, "warmup");
}
export function baseline(data) { workload(data, "baseline"); }
export function chaos(data) { workload(data, "chaos"); }
export function recovery(data) { workload(data, "recovery"); }

let pendingProbe;

function probeRequest(method, path, body, token, key) {
  const headers = jsonHeaders(token);
  if (key) headers["Idempotency-Key"] = key;
  const response = send(method, `${baseURL}${path}`, body, {
    headers, responseType: "text", timeout: "5s", tags: { operation: path, phase: "dispatch_probe" },
  });
  let result = null;
  try {
    result = response.json();
  } catch (_) {
    // A gateway/network failure can omit the JSON body.
  }
  return { status: response.status, result };
}

function checkDispatch(data, probe) {
  const { ticketID } = probe;
  const query = { ticket_id: ticketID };
  const assignment = probeRequest("POST", "/tickets/assign-brigade", {
    ticket_id: ticketID, brigade_id: probeBrigade,
  }, data.adminToken, `${probe.key}-assign`);
  if (assignment.status !== 200) return "assignment_failed";

  const lookup = probeRequest("GET", "/tickets/get", query, data.adminToken).result;
  const ticket = lookup && lookup.ticket;
  if (!ticket || ticket.id !== ticketID || ticket.brigade_id !== probeBrigade ||
      !["ASSIGNED", "IN_PROGRESS"].includes(ticket.status)) return "assigned_state_unverified";

  const statusHistory = probeRequest("GET", "/tickets/status-history", query, data.adminToken).result;
  const history = statusHistory && statusHistory.history;
  const assignments = Array.isArray(history) ? history.filter(transition => transition.new_status === "ASSIGNED").length : 0;
  if (assignments > 1) return "duplicate_assignment";
  if (assignments !== 1) return "assignment_history_unverified";

  const deadline = Date.now() + 8000;
  do {
    const audit = probeRequest("GET", "/audit/list", {
      entity_id: ticketID, action: "ticket.assigned", topic: "tickets.events.v1", limit: 2,
    }, data.adminToken).result;
    if (audit && (Number(audit.total) > 1 || (audit.entries && audit.entries.length > 1))) return "duplicate_assignment_event";
    if (audit && audit.entries && audit.entries.length === 1) return "verified";
    sleep(0.5);
  } while (Date.now() < deadline);
  return "assignment_event_unverified";
}

export function dispatchProbe(data) {
  const started = Date.now();
  const resumed = Boolean(pendingProbe);
  const probe = pendingProbe || {
    key: `load-test-${data.runID}-${exec.scenario.iterationInTest}`,
  };
  pendingProbe = probe;
  console.log(`dispatch-probe-start ${JSON.stringify({ key: probe.key, startedAt: new Date(started).toISOString() })}`);

  let result = "create_unverified";
  if (!probe.ticketID) {
    const created = probeRequest("POST", "/tickets/create", {
      department_id: data.probeDepartment, category_id: data.probeCategory,
      title: probe.key, description: "Controlled chaos dispatch probe", priority: "MEDIUM",
      address: "Москва, Тверская улица, 1", latitude: 55.757393, longitude: 37.613218,
    }, data.residentToken, probe.key);
    if (created.status === 201 && created.result && created.result.ticket) probe.ticketID = created.result.ticket.id;
  }
  if (probe.ticketID) {
    // Keep retrying the same probe across transient failures and clean up its own ticket only.
    if (!probe.outcome) probe.outcome = checkDispatch(data, probe);
    result = probe.outcome;
    if (["verified", "duplicate_assignment", "duplicate_assignment_event"].includes(result)) {
      const canceled = probeRequest("POST", "/tickets/cancel", {
        ticket_id: probe.ticketID, reason: "Chaos probe finished",
      }, data.adminToken, `${probe.key}-cancel`);
      if (canceled.status === 200) pendingProbe = null;
      else result = "cleanup_unverified";
    } else {
      probe.outcome = null;
    }
  }

  const durationMs = Date.now() - started;
  dispatchProbeFailures.add(result !== "verified");
  dispatchProbeDuration.add(durationMs);
  console.log(`dispatch-probe ${JSON.stringify({
    key: probe.key, ticketID: probe.ticketID, resumed, result, outcome: probe.outcome,
    startedAt: new Date(started).toISOString(), finishedAt: new Date().toISOString(), durationMs,
  })}`);
  sleep(5);
}
