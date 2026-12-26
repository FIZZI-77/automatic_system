import { gatewayRequest } from "./support/gateway-request";
import { expect, test, type APIRequestContext } from "@playwright/test";
import { randomUUID } from "node:crypto";
import {
  bearer,
  createEphemeralAccount,
  deleteEphemeralAccount,
  type EphemeralAccount,
} from "./support/ephemeral-auth";
import {
  queryClickHouse,
  queryPlatformPostgres,
  queryTicketPostgres,
} from "./support/cluster-storage";

const departmentID = "10000000-0000-4000-8000-000000000001";
const categoryID = "20000000-0000-4000-8000-000000000001";
const occupiedSeedBrigadeID = "30000000-0000-4000-8000-000000000003";
const manualBrigadeID = "30000000-0000-4000-8000-000000000004";
const cancelBrigadeID = "30000000-0000-4000-8000-000000000005";

type DispatchOperation = {
  id: string;
  ticket_id: string;
  brigade_id?: string;
  route_id?: string;
  mode: number;
  status: number;
  version: number;
};

async function callGateway(
  request: APIRequestContext,
  account: EphemeralAccount,
  path: string,
  data: unknown = {},
) {
  const response = await gatewayRequest(request, path, {
    headers: bearer(account.token),
    data,
  });
  const body = await response.json().catch(() => ({}));
  return { response, body };
}

test.describe("Dispatch API: ручное, отменённое и автоматическое назначение", () => {
  test.skip(
    process.env.E2E_STORAGE_ASSERTIONS !== "1",
    "Нужен доступ kubectl к тестовому кластеру",
  );
  let admin: EphemeralAccount;
  let dispatcher: EphemeralAccount;
  let resident: EphemeralAccount;
  let worker: EphemeralAccount;
  let workerProfileID = "";
  let workerWorkProfileID = "";
  let workerMemberID = "";
  let adminUserProfileID = "";
  let userProfileID = "";
  let workProfileID = "";
  const ticketIDs: string[] = [];
  const operationIDs: string[] = [];
  const routeIDs: string[] = [];
  const locationEventIDs: string[] = [];
  let occupiedSeedStatus = "";
  const suffix = randomUUID().replaceAll("-", "");

  test.beforeAll(async ({ request }) => {
    admin = await createEphemeralAccount(request, "admin");
    dispatcher = await createEphemeralAccount(request, "dispatcher");
    resident = await createEphemeralAccount(request, "user");
    worker = await createEphemeralAccount(request, "worker");
    adminUserProfileID = queryPlatformPostgres(
      "profile_db",
      `SELECT id FROM user_profiles WHERE user_id='${admin.userID}'`,
    );
    userProfileID = queryPlatformPostgres(
      "profile_db",
      `SELECT id FROM user_profiles WHERE user_id='${dispatcher.userID}'`,
    );
    expect(userProfileID).not.toBe("");

    const work = await callGateway(request, admin, "/work-profiles/create", {
      user_profile_id: userProfileID,
      department_id: departmentID,
      employee_number: `DISPATCH-${suffix}`,
      position: "E2E dispatcher",
    });
    expect(work.response.status(), JSON.stringify(work.body)).toBe(201);
    workProfileID = work.body.details.work_profile.id;
    const activated = await callGateway(request, admin, "/work-profiles/set-status", {
      id: workProfileID,
      status: "active",
      reason: "dispatch e2e",
    });
    expect(activated.response.status(), JSON.stringify(activated.body)).toBe(
      200,
    );

    await expect
      .poll(
        async () => {
          const resolved = await callGateway(
            request,
            dispatcher,
            "/profile-checks/resolve-working-department",
            { user_id: dispatcher.userID },
          );
          return (
            resolved.response.status() === 200 &&
            resolved.body.can_operate === true &&
            resolved.body.department_id === departmentID
          );
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    occupiedSeedStatus = queryPlatformPostgres(
      "brigade_db",
      `SELECT status FROM brigades WHERE id='${occupiedSeedBrigadeID}'`,
    );
    queryPlatformPostgres(
      "brigade_db",
      `UPDATE brigades SET status='BUSY', updated_at=now() WHERE id='${occupiedSeedBrigadeID}'`,
    );

    workerProfileID = queryPlatformPostgres(
      "profile_db",
      `SELECT id FROM user_profiles WHERE user_id='${worker.userID}'`,
    );
    const workerProfile = await callGateway(request, admin, "/work-profiles/create", {
      user_profile_id: workerProfileID,
      department_id: departmentID,
      employee_number: `WORKER-${suffix}`,
      position: "E2E worker",
    });
    expect(workerProfile.response.status(), JSON.stringify(workerProfile.body)).toBe(201);
    workerWorkProfileID = workerProfile.body.details.work_profile.id;
    const activeWorker = await callGateway(request, admin, "/work-profiles/set-status", {
      id: workerWorkProfileID,
      status: "active",
      reason: "dispatch E2E worker",
    });
    expect(activeWorker.response.status(), JSON.stringify(activeWorker.body)).toBe(200);
    const member = await callGateway(request, admin, "/brigade-members/add", {
      brigade_id: manualBrigadeID,
      user_id: worker.userID,
      profile_id: workerWorkProfileID,
      role: "trainee",
    });
    expect(member.response.status(), JSON.stringify(member.body)).toBe(201);
    workerMemberID = member.body.member.id;

    const locations = [
      [manualBrigadeID, 55.7596, 37.615],
      [cancelBrigadeID, 55.7658, 37.6088],
    ] as const;
    const sequence = Date.now();
    for (const [
      index,
      [brigadeID, latitude, longitude],
    ] of locations.entries()) {
      const eventID = randomUUID();
      locationEventIDs.push(eventID);
      const recorded = await callGateway(request, dispatcher, "/locations/record", {
        event_id: eventID,
        event_version: 1,
        occurred_at: new Date().toISOString(),
        device_id: `dispatch-e2e-${index}-${suffix}`,
        vehicle_id: randomUUID(),
        brigade_id: brigadeID,
        sequence: sequence + index,
        latitude,
        longitude,
        speed_kmh: 0,
        heading: 0,
        accuracy_meters: 2,
        simulated: true,
      });
      expect(recorded.response.status(), JSON.stringify(recorded.body)).toBe(
        201,
      );
    }
  });

  test.afterAll(() => {
    if (operationIDs.length) {
      const ids = operationIDs.map((id) => `'${id}'`).join(",");
      queryPlatformPostgres(
        "dispatch",
        `DELETE FROM dispatch_outbox_events WHERE aggregate_id IN (${ids}); DELETE FROM dispatch_operations WHERE id IN (${ids})`,
      );
    }
    if (routeIDs.length) {
      const ids = routeIDs.map((id) => `'${id}'`).join(",");
      queryPlatformPostgres(
        "routing",
        `DELETE FROM outbox_events WHERE aggregate_id IN (${ids}); DELETE FROM routes WHERE id IN (${ids})`,
      );
    }
    if (ticketIDs.length) {
      const ids = ticketIDs.map((id) => `'${id}'`).join(",");
      queryTicketPostgres(
        `DELETE FROM outbox_events WHERE aggregate_id IN (SELECT id FROM ticket_reports WHERE ticket_id IN (${ids})); DELETE FROM ticket_reports WHERE ticket_id IN (${ids}); DELETE FROM ticket_status_history WHERE ticket_id IN (${ids}); DELETE FROM outbox_events WHERE aggregate_id IN (${ids}); DELETE FROM tickets WHERE id IN (${ids})`,
      );
    }
    if (workerMemberID) {
      queryPlatformPostgres(
        "brigade_db",
        `DELETE FROM brigade_member_status_history WHERE member_id='${workerMemberID}'; DELETE FROM brigade_member_history WHERE member_id='${workerMemberID}'; DELETE FROM brigade_members WHERE id='${workerMemberID}';`,
      );
    }
    if (workerWorkProfileID) {
      queryPlatformPostgres(
        "profile_db",
        `DELETE FROM work_profile_status_history WHERE work_profile_id='${workerWorkProfileID}'; DELETE FROM outbox_events WHERE aggregate_id='${workerWorkProfileID}'; DELETE FROM work_profiles WHERE id='${workerWorkProfileID}';`,
      );
    }
    if (workerProfileID) {
      queryPlatformPostgres(
        "profile_db",
        `DELETE FROM outbox_events WHERE aggregate_id='${workerProfileID}'; DELETE FROM user_profiles WHERE id='${workerProfileID}';`,
      );
    }
    if (worker) deleteEphemeralAccount(worker);
    if (resident) {
      queryPlatformPostgres("profile_db", `DELETE FROM user_profiles WHERE user_id='${resident.userID}';`);
      deleteEphemeralAccount(resident);
    }
    if (locationEventIDs.length) {
      queryPlatformPostgres(
        "location",
        `DELETE FROM position_history WHERE event_id IN (${locationEventIDs.map((id) => `'${id}'`).join(",")})`,
      );
    }
    queryPlatformPostgres(
      "brigade_db",
      `
      UPDATE brigades SET status='AVAILABLE', dispatch_operation_id=NULL, dispatch_ticket_id=NULL, updated_at=now() WHERE id IN ('${manualBrigadeID}','${cancelBrigadeID}');
      UPDATE brigades SET status='${occupiedSeedStatus || "AVAILABLE"}', updated_at=now() WHERE id='${occupiedSeedBrigadeID}';
      DELETE FROM brigade_status_history WHERE brigade_id IN ('${manualBrigadeID}','${cancelBrigadeID}') AND changed_by_user_id='${dispatcher?.userID}';
    `,
    );
    if (workProfileID) {
      queryPlatformPostgres(
        "profile_db",
        `DELETE FROM work_profile_status_history WHERE work_profile_id='${workProfileID}'; DELETE FROM outbox_events WHERE aggregate_id='${workProfileID}'; DELETE FROM work_profiles WHERE id='${workProfileID}'`,
      );
    }
    if (userProfileID)
      queryPlatformPostgres(
        "profile_db",
        `DELETE FROM outbox_events WHERE aggregate_id='${userProfileID}'; DELETE FROM user_profiles WHERE id='${userProfileID}'`,
      );
    if (adminUserProfileID)
      queryPlatformPostgres(
        "profile_db",
        `DELETE FROM outbox_events WHERE aggregate_id='${adminUserProfileID}'; DELETE FROM user_profiles WHERE id='${adminUserProfileID}'`,
      );
    if (dispatcher) deleteEphemeralAccount(dispatcher);
    if (admin) deleteEphemeralAccount(admin);
  });

  test("житель создаёт заявку, диспетчер назначает бригаду, сотрудник закрывает работу с отчётом", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const createTicket = async (label: string, author = dispatcher) => {
      const created = await callGateway(request, author, "/tickets/create", {
        department_id: departmentID,
        category_id: categoryID,
        user_id: author.userID,
        title: `Dispatch E2E ${label} ${suffix}`,
        description: label,
        priority: "HIGH",
        address: "Москва",
        latitude: 55.7605,
        longitude: 37.612,
      });
      expect(created.response.status(), JSON.stringify(created.body)).toBe(201);
      ticketIDs.push(created.body.ticket.id);
      return created.body.ticket.id as string;
    };

    const beforeInvalid = queryPlatformPostgres(
      "dispatch",
      "SELECT count(*) FROM dispatch_operations",
    );
    const invalid = await callGateway(request, dispatcher, "/dispatch/reserve", {
      ticket_id: randomUUID(),
    });
    expect(invalid.response.status()).toBe(400);
    expect(
      queryPlatformPostgres(
        "dispatch",
        "SELECT count(*) FROM dispatch_operations",
      ),
    ).toBe(beforeInvalid);

    const manualTicketID = await createTicket("manual", resident);
    const preview = await callGateway(request, dispatcher, "/dispatch/preview", {
      ticket_id: manualTicketID,
      limit: 10,
    });
    expect(preview.response.status(), JSON.stringify(preview.body)).toBe(200);
    expect(
      preview.body.candidates.some(
        (candidate: { brigade_id: string }) =>
          candidate.brigade_id === manualBrigadeID,
      ),
    ).toBe(true);

    const reserved = await callGateway(request, dispatcher, "/dispatch/reserve", {
      ticket_id: manualTicketID,
      brigade_id: manualBrigadeID,
      requested_by: dispatcher.userID,
      reservation_ttl_seconds: 120,
    });
    expect(reserved.response.status(), JSON.stringify(reserved.body)).toBe(201);
    const manual = reserved.body.operation as DispatchOperation;
    operationIDs.push(manual.id);
    expect(
      queryPlatformPostgres(
        "dispatch",
        `SELECT mode||'|'||status||'|'||brigade_id FROM dispatch_operations WHERE id='${manual.id}'`,
      ),
    ).toBe(`MANUAL|RESERVED|${manualBrigadeID}`);
    const manualVersion = Number(
      queryPlatformPostgres(
        "dispatch",
        `SELECT version FROM dispatch_operations WHERE id='${manual.id}'`,
      ),
    );
    expect(manual.version).toBe(manualVersion);
    expect(
      queryPlatformPostgres(
        "brigade_db",
        `SELECT status FROM brigades WHERE id='${manualBrigadeID}'`,
      ),
    ).toBe("BUSY");
    expect(
      (
        await callGateway(request, dispatcher, "/dispatch/get", { id: manual.id })
      ).response.status(),
    ).toBe(200);
    expect(
      (
        await callGateway(request, dispatcher, "/dispatch/list", {
          ticket_id: manualTicketID,
          status: "RESERVED",
          limit: 20,
          offset: 0,
        })
      ).response.status(),
    ).toBe(200);

    const confirmed = await callGateway(request, dispatcher, "/dispatch/confirm", {
      id: manual.id,
      confirmed_by: dispatcher.userID,
      expected_version: manualVersion,
    });
    expect(confirmed.response.status(), JSON.stringify(confirmed.body)).toBe(
      200,
    );
    const assigned = confirmed.body.operation as DispatchOperation;
    expect(assigned.status).toBe(4);
    expect(assigned.route_id).toBeTruthy();
    routeIDs.push(assigned.route_id!);
    expect(
      queryPlatformPostgres(
        "dispatch",
        `SELECT status||'|'||route_id FROM dispatch_operations WHERE id='${manual.id}'`,
      ),
    ).toBe(`ASSIGNED|${assigned.route_id}`);
    expect(
      queryPlatformPostgres(
        "routing",
        `SELECT status FROM routes WHERE id='${assigned.route_id}'`,
      ),
    ).toBe("PLANNED");
    expect(
      queryTicketPostgres(
        `SELECT status||'|'||brigade_id FROM tickets WHERE id='${manualTicketID}'`,
      ),
    ).toBe(`ASSIGNED|${manualBrigadeID}`);

    const cancelTicketID = await createTicket("cancel");
    const cancelReserved = await callGateway(
      request,
      dispatcher,
      "/dispatch/reserve",
      {
        ticket_id: cancelTicketID,
        brigade_id: cancelBrigadeID,
        requested_by: dispatcher.userID,
        reservation_ttl_seconds: 120,
      },
    );
    expect(
      cancelReserved.response.status(),
      JSON.stringify(cancelReserved.body),
    ).toBe(201);
    const cancellable = cancelReserved.body.operation as DispatchOperation;
    operationIDs.push(cancellable.id);
    const cancelled = await callGateway(request, dispatcher, "/dispatch/cancel", {
      id: cancellable.id,
      cancelled_by: dispatcher.userID,
      expected_version: cancellable.version,
      reason: "dispatch e2e cancellation",
    });
    expect(cancelled.response.status(), JSON.stringify(cancelled.body)).toBe(
      200,
    );
    expect(
      queryPlatformPostgres(
        "dispatch",
        `SELECT status FROM dispatch_operations WHERE id='${cancellable.id}'`,
      ),
    ).toBe("CANCELLED");
    expect(
      queryPlatformPostgres(
        "brigade_db",
        `SELECT status FROM brigades WHERE id='${cancelBrigadeID}'`,
      ),
    ).toBe("AVAILABLE");
    const staleCancel = await callGateway(request, dispatcher, "/dispatch/cancel", {
      id: cancellable.id,
      cancelled_by: dispatcher.userID,
      expected_version: cancellable.version,
      reason: "repeat",
    });
    expect(staleCancel.response.status()).toBe(409);

    const autoTicketID = await createTicket("auto");
    const automatic = await callGateway(request, dispatcher, "/dispatch/auto", {
      ticket_id: autoTicketID,
      requested_by: dispatcher.userID,
      candidate_limit: 10,
    });
    expect(automatic.response.status(), JSON.stringify(automatic.body)).toBe(
      201,
    );
    const auto = automatic.body.operation as DispatchOperation;
    operationIDs.push(auto.id);
    expect(auto.status).toBe(4);
    expect(auto.mode).toBe(2);
    expect(auto.route_id).toBeTruthy();
    routeIDs.push(auto.route_id!);
    expect(
      queryPlatformPostgres(
        "dispatch",
        `SELECT mode||'|'||status FROM dispatch_operations WHERE id='${auto.id}'`,
      ),
    ).toBe("AUTOMATIC|ASSIGNED");
    expect(
      queryTicketPostgres(
        `SELECT status||'|'||brigade_id FROM tickets WHERE id='${autoTicketID}'`,
      ),
    ).toBe(`ASSIGNED|${auto.brigade_id}`);
    expect(
      queryPlatformPostgres(
        "routing",
        `SELECT count(*) FROM routes WHERE id='${auto.route_id}' AND ticket_id='${autoTicketID}'`,
      ),
    ).toBe("1");

    const forbidden = await callGateway(request, resident, "/tickets/complete", {
      ticket_id: manualTicketID,
      comment: "resident cannot complete work",
    });
    expect(forbidden.response.status()).toBe(403);
    const working = await callGateway(request, worker, "/tickets/change-status", {
      ticket_id: manualTicketID,
      new_status: "in_progress",
      comment: "worker started",
    });
    expect(working.response.status(), JSON.stringify(working.body)).toBe(200);
    for (const status of ["ACTIVE", "COMPLETED"]) {
      const updated = await callGateway(request, dispatcher, "/routing/set-status", {
        id: assigned.route_id,
        status,
      });
      expect(updated.response.status(), JSON.stringify(updated.body)).toBe(200);
    }
    const report = await callGateway(request, worker, "/tickets/reports/create", {
      ticket_id: manualTicketID,
      description: "Dispatch E2E work report",
      file_ids: [],
    });
    expect(report.response.status(), JSON.stringify(report.body)).toBe(200);
    const completed = await callGateway(request, worker, "/tickets/complete", {
      ticket_id: manualTicketID,
      comment: "worker completed work",
    });
    expect(completed.response.status(), JSON.stringify(completed.body)).toBe(200);
    expect(queryTicketPostgres(`SELECT status FROM tickets WHERE id='${manualTicketID}'`)).toBe("DONE");
    expect(queryTicketPostgres(
      `SELECT count(*) FROM ticket_reports WHERE ticket_id='${manualTicketID}' AND author_user_id='${worker.userID}'`,
    )).toBe("1");
    expect(queryPlatformPostgres(
      "routing",
      `SELECT status FROM routes WHERE id='${assigned.route_id}'`,
    )).toBe("COMPLETED");
    await expect.poll(() => queryClickHouse(
      `SELECT uniqExact(event_type) FROM analytics.domain_events FINAL WHERE ticket_id='${manualTicketID}' AND topic='tickets.events.v1' AND event_type IN ('ticket.created','ticket.assigned','ticket.report.created','ticket.completed')`,
    ), { timeout: 45_000 }).toBe("4");
    await expect.poll(() => queryPlatformPostgres(
      "brigade_db",
      `SELECT status||'|'||(dispatch_operation_id IS NULL AND dispatch_ticket_id IS NULL)::text
       FROM brigades WHERE id='${manualBrigadeID}'`,
    )).toBe("AVAILABLE|true");
  });
});
