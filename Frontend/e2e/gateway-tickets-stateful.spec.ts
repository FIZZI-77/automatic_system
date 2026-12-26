import { gatewayRequest } from "./support/gateway-request";
import { expect, test, type APIRequestContext } from "@playwright/test";
import { createHash, randomUUID } from "node:crypto";
import { gatewayUrl } from "./support/environment";
import {
  bearer,
  createEphemeralAccount,
  deleteEphemeralAccount,
  type EphemeralAccount,
} from "./support/ephemeral-auth";
import {
  queryPlatformPostgres,
  queryTicketPostgres,
} from "./support/cluster-storage";

const departmentID = "10000000-0000-4000-8000-000000000001";
const categoryID = "20000000-0000-4000-8000-000000000001";

async function callGateway(
  request: APIRequestContext,
  account: EphemeralAccount | undefined,
  path: string,
  data: unknown = {},
  headers?: Record<string, string>,
) {
  const response = await gatewayRequest(request, path, {
    headers: { ...(account && bearer(account.token)), ...headers },
    data,
  });
  const body = await response.json().catch(() => ({}));
  return { response, body };
}

test.describe("Tickets API: жизненный цикл и фактические записи", () => {
  test.skip(
    process.env.E2E_STORAGE_ASSERTIONS !== "1",
    "Нужен доступ kubectl к тестовому кластеру",
  );
  let admin: EphemeralAccount;
  const ticketIDs: string[] = [];
  const integrationIDs: string[] = [];
  const brigadeID = "30000000-0000-4000-8000-000000000004";
  let brigadeStatus = "";
  let brigadeOperationID = "";
  let brigadeTicketID = "";
  const locationEventIDs: string[] = [];
  const suffix = randomUUID();

  test.beforeAll(async ({ request }) => {
    admin = await createEphemeralAccount(request, "admin");
    [brigadeStatus, brigadeOperationID, brigadeTicketID] = queryPlatformPostgres(
      "brigade_db",
      `SELECT status||'|'||COALESCE(dispatch_operation_id::text,'')||'|'||COALESCE(dispatch_ticket_id::text,'')
       FROM brigades WHERE id='${brigadeID}'`,
    ).split("|");
  });
  test.afterAll(() => {
    if (ticketIDs.length) {
      const ids = ticketIDs.map((value) => `'${value}'`).join(",");
      queryPlatformPostgres(
        "dispatch",
        `DELETE FROM dispatch_outbox_events WHERE aggregate_id IN (SELECT id FROM dispatch_operations WHERE ticket_id IN (${ids})); DELETE FROM dispatch_operations WHERE ticket_id IN (${ids})`,
      );
      queryPlatformPostgres(
        "routing",
        `DELETE FROM outbox_events WHERE aggregate_id IN (SELECT id FROM routes WHERE ticket_id IN (${ids})); DELETE FROM routes WHERE ticket_id IN (${ids})`,
      );
      queryTicketPostgres(
        `DELETE FROM ticket_report_files WHERE report_id IN (SELECT id FROM ticket_reports WHERE ticket_id IN (${ids})); DELETE FROM ticket_reports WHERE ticket_id IN (${ids}); DELETE FROM ticket_status_history WHERE ticket_id IN (${ids}); DELETE FROM outbox_events WHERE aggregate_id IN (${ids}); DELETE FROM tickets WHERE id IN (${ids});`,
      );
    }
    if (integrationIDs.length)
      queryTicketPostgres(
        `DELETE FROM ticket_integrations WHERE id IN (${integrationIDs.map((value) => `'${value}'`).join(",")})`,
      );
    if (brigadeStatus)
      queryPlatformPostgres(
        "brigade_db",
        `UPDATE brigades SET status='${brigadeStatus}',dispatch_operation_id=NULLIF('${brigadeOperationID}','')::uuid,
         dispatch_ticket_id=NULLIF('${brigadeTicketID}','')::uuid,updated_at=now() WHERE id='${brigadeID}';
         DELETE FROM brigade_status_history WHERE brigade_id='${brigadeID}' AND changed_by_user_id='${admin?.userID}'`,
      );
    if (locationEventIDs.length)
      queryPlatformPostgres(
        "location",
        `DELETE FROM position_history WHERE event_id IN (${locationEventIDs.map((id) => `'${id}'`).join(",")})`,
      );
    if (admin) deleteEphemeralAccount(admin);
  });

  test("create/update/assign/status/report/complete/feedback сохраняют согласованное состояние", async ({
    request,
  }) => {
    const invalidBefore = queryTicketPostgres("SELECT count(*) FROM tickets");
    const invalid = await callGateway(request, admin, "/tickets/create", {
      title: "invalid",
    });
    expect(invalid.response.status()).toBe(400);
    expect(queryTicketPostgres("SELECT count(*) FROM tickets")).toBe(
      invalidBefore,
    );

    const created = await callGateway(request, admin, "/tickets/create", {
      department_id: departmentID,
      category_id: categoryID,
      user_id: admin.userID,
      title: `E2E ticket ${suffix}`,
      description: "created",
      priority: "HIGH",
      address: "Москва",
      latitude: 55.76,
      longitude: 37.61,
    });
    expect(created.response.status(), JSON.stringify(created.body)).toBe(201);
    const ticketID = created.body.ticket.id as string;
    ticketIDs.push(ticketID);
    expect(
      queryTicketPostgres(`SELECT title FROM tickets WHERE id='${ticketID}'`),
    ).toBe(`E2E ticket ${suffix}`);

    // Назначение теперь требует готовую бригаду со сменой, составом и зоной.
    // Используем ту же полную seed-фикстуру, что и stateful-тест Dispatch.
    const eligibility = await callGateway(
      request,
      admin,
      "/brigades/can-handle-ticket",
      {
        brigade_id: brigadeID,
        department_id: departmentID,
        latitude: 55.76,
        longitude: 37.61,
      },
    );
    expect(
      eligibility.response.status(),
      JSON.stringify(eligibility.body),
    ).toBe(200);
    expect(eligibility.body.can_handle, JSON.stringify(eligibility.body)).toBe(
      true,
    );
    const eventID = randomUUID();
    locationEventIDs.push(eventID);
    const location = await callGateway(request, admin, "/locations/record", {
      event_id: eventID,
      event_version: 1,
      occurred_at: new Date().toISOString(),
      device_id: `ticket-e2e-${suffix}`,
      vehicle_id: randomUUID(),
      brigade_id: brigadeID,
      sequence: Date.now(),
      latitude: 55.7596,
      longitude: 37.615,
    });
    expect(location.response.status(), JSON.stringify(location.body)).toBe(201);
    expect(
      queryPlatformPostgres(
        "brigade_db",
        `SELECT count(*) FROM brigades WHERE id='${brigadeID}'`,
      ),
    ).toBe("1");

    expect(
      (
        await callGateway(request, admin, "/tickets/get", { ticket_id: ticketID })
      ).response.status(),
    ).toBe(200);
    expect(
      (
        await callGateway(request, admin, "/tickets/list", {
          user_id: admin.userID,
          limit: 20,
          offset: 0,
        })
      ).response.status(),
    ).toBe(200);
    expect(
      (
        await callGateway(request, admin, "/tickets/update", {
          ticket_id: ticketID,
          title: "E2E updated",
          priority: "EMERGENCY",
        })
      ).response.status(),
    ).toBe(200);
    expect(
      queryTicketPostgres(
        `SELECT title||'|'||priority FROM tickets WHERE id='${ticketID}'`,
      ),
    ).toBe("E2E updated|EMERGENCY");

    const assigned = await callGateway(request, admin, "/tickets/assign-brigade", {
      ticket_id: ticketID,
      brigade_id: brigadeID,
      comment: "e2e",
    });
    expect(assigned.response.status(), JSON.stringify(assigned.body)).toBe(200);
    expect(
      queryTicketPostgres(
        `SELECT brigade_id::text||'|'||status FROM tickets WHERE id='${ticketID}'`,
      ),
    ).toBe(`${brigadeID}|ASSIGNED`);
    expect(
      (
        await callGateway(request, admin, "/tickets/change-status", {
          ticket_id: ticketID,
          new_status: "in_progress",
          comment: "e2e",
        })
      ).response.status(),
    ).toBe(200);

    const report = await callGateway(request, admin, "/tickets/reports/create", {
      ticket_id: ticketID,
      description: "E2E work",
      file_ids: [],
    });
    expect(report.response.status(), JSON.stringify(report.body)).toBe(200);
    expect(
      queryTicketPostgres(
        `SELECT count(*) FROM ticket_reports WHERE ticket_id='${ticketID}' AND description='E2E work'`,
      ),
    ).toBe("1");
    expect(
      (
        await callGateway(request, admin, "/tickets/reports/list", {
          ticket_id: ticketID,
        })
      ).response.status(),
    ).toBe(200);

    expect(
      (
        await callGateway(request, admin, "/tickets/complete", {
          ticket_id: ticketID,
          comment: "done",
        })
      ).response.status(),
    ).toBe(200);
    expect(
      queryTicketPostgres(`SELECT status FROM tickets WHERE id='${ticketID}'`),
    ).toBe("DONE");
    const feedback = await callGateway(request, admin, "/tickets/feedback/submit", {
      ticket_id: ticketID,
      rating: 5,
      problem_resolved: true,
      comment: "ok",
    });
    expect(feedback.response.status(), JSON.stringify(feedback.body)).toBe(200);
    expect(
      queryTicketPostgres(
        `SELECT feedback_rating||'|'||feedback_resolved FROM tickets WHERE id='${ticketID}'`,
      ),
    ).toBe("5|true");
    expect(
      (
        await callGateway(request, admin, "/tickets/feedback/get", {
          ticket_id: ticketID,
        })
      ).response.status(),
    ).toBe(200);
    expect(
      (
        await callGateway(request, admin, "/tickets/status-history", {
          ticket_id: ticketID,
          limit: 100,
          offset: 0,
        })
      ).response.status(),
    ).toBe(200);
  });

  test("отмена заявки идемпотентна при повторе того же запроса", async ({
    request,
  }) => {
    const created = await callGateway(request, admin, "/tickets/create", {
      department_id: departmentID,
      category_id: categoryID,
      user_id: admin.userID,
      title: `E2E cancel ${suffix}`,
      description: "cancel",
      priority: "LOW",
      address: "Москва",
      latitude: 55.76,
      longitude: 37.61,
    });
    expect(created.response.status(), JSON.stringify(created.body)).toBe(201);
    const ticketID = created.body.ticket.id as string;
    ticketIDs.push(ticketID);
    const body = { ticket_id: ticketID, reason: "e2e" };
    const headers = { "X-Idempotency-Key": randomUUID() };
    for (let attempt = 0; attempt < 2; attempt++) {
      const canceled = await callGateway(request, admin, "/tickets/cancel", body, headers);
      expect(canceled.response.status(), JSON.stringify(canceled.body)).toBe(200);
      expect(canceled.body.ticket.status).toBe("CANCELED");
    }
    expect(
      queryTicketPostgres(`SELECT status FROM tickets WHERE id='${ticketID}'`),
    ).toBe("CANCELED");
    expect(queryTicketPostgres(
      `SELECT count(*) FROM outbox_events WHERE aggregate_id='${ticketID}' AND event_type='ticket.canceled'`,
    )).toBe("1");
    expect(
      (
        await callGateway(request, admin, "/tickets/cancel", {
          ticket_id: ticketID,
          reason: "again",
        })
      ).response.status(),
    ).toBe(409);
  });

  test("incident requests attach/detach/list сохраняют состав инцидента", async ({
    request,
  }) => {
    const makeRequest = async (title: string) => {
      const result = await callGateway(request, admin, "/tickets/requests/create", {
        department_id: departmentID,
        category_id: categoryID,
        title,
        description: "e2e",
        priority: "HIGH",
        address: "Москва",
        latitude: 55.76,
        longitude: 37.61,
      });
      expect(result.response.status(), JSON.stringify(result.body)).toBe(201);
      ticketIDs.push(result.body.incident.id, result.body.request.id);
      return result.body as {
        incident: { id: string };
        request: { id: string };
      };
    };
    const first = await makeRequest(`E2E incident A ${suffix}`);
    const second = await makeRequest(`E2E incident B ${suffix}`);
    const detachOwnIncident = await callGateway(
      request,
      admin,
      "/tickets/requests/detach",
      { request_id: second.request.id, reason: "prepare attach" },
    );
    expect(
      detachOwnIncident.response.status(),
      JSON.stringify(detachOwnIncident.body),
    ).toBe(200);
    const attach = await callGateway(request, admin, "/tickets/requests/attach", {
      incident_id: first.incident.id,
      request_id: second.request.id,
      reason: "e2e",
    });
    expect(attach.response.status(), JSON.stringify(attach.body)).toBe(200);
    expect(
      queryTicketPostgres(
        `SELECT incident_id FROM tickets WHERE id='${second.request.id}'`,
      ),
    ).toBe(first.incident.id);
    expect(
      (
        await callGateway(request, admin, "/tickets/requests/list", {
          incident_id: first.incident.id,
          limit: 100,
          offset: 0,
        })
      ).response.status(),
    ).toBe(200);
    expect(
      (
        await callGateway(request, admin, "/tickets/requests/detach", {
          request_id: second.request.id,
          reason: "e2e",
        })
      ).response.status(),
    ).toBe(200);
    expect(
      queryTicketPostgres(
        `SELECT COALESCE(incident_id::text,'') FROM tickets WHERE id='${second.request.id}'`,
      ),
    ).toBe("");
  });

  test("обращения двух жителей образуют один инцидент, повтор ключа возвращает то же обращение", async ({ request }) => {
    const firstUser = await createEphemeralAccount(request, "user");
    let secondUser: EphemeralAccount | undefined;
    try {
      secondUser = await createEphemeralAccount(request, "user");
      const key = randomUUID();
      const payload = {
        department_id: departmentID,
        category_id: categoryID,
        title: `E2E common defect ${key}`,
        description: "Two residents reported a common incident",
        address: "E2E isolated location",
        latitude: -65.4321,
        longitude: 5 + Number.parseInt(key.slice(0, 8), 16) / 100_000_000,
        priority: "HIGH",
      };
      async function submit(account: EphemeralAccount, title: string) {
        const response = await request.post(`${gatewayUrl}/tickets/requests/create`, {
          headers: { ...bearer(account.token), "X-Idempotency-Key": key },
          data: { ...payload, title },
        });
        expect(response.status(), await response.text()).toBe(201);
        return response.json() as Promise<{
          request: { id: string; user_id: string };
          incident: { id: string };
          duplicate_matched: boolean;
        }>;
      }
      const first = await submit(firstUser, payload.title);
      ticketIDs.push(first.incident.id, first.request.id);
      const again = await submit(firstUser, payload.title);
      expect(again).toEqual(first);
      const second = await submit(secondUser, `${payload.title} (another resident)`);
      ticketIDs.push(second.request.id);
      if (second.incident.id !== first.incident.id) ticketIDs.push(second.incident.id);
      expect(second.duplicate_matched).toBe(true);
      expect(second.incident.id).toBe(first.incident.id);
      expect(second.request.id).not.toBe(first.request.id);
      expect([first.request.user_id, second.request.user_id]).toEqual([firstUser.userID, secondUser.userID]);
      const doStep = async (account: EphemeralAccount, route: string, body: Record<string, unknown>, expected: number) => {
        const result = await callGateway(request, account, route, body);
        expect(result.response.status(), JSON.stringify(result.body)).toBe(expected);
        return result.body;
      };
      // A resident can withdraw a report, never the canonical repair.
      await doStep(firstUser, "/tickets/cancel", {ticket_id:first.incident.id,reason:"withdraw"},403);
      await doStep(firstUser, "/tickets/cancel", {ticket_id:first.request.id,reason:"withdraw"},200);
      await doStep(admin, "/tickets/change-status", {ticket_id:second.request.id,new_status:"assigned"},409);
      const detail=await doStep(admin, "/tickets/get", {ticket_id:first.incident.id},200);
      expect(detail.ticket.dispatch_kind).toBe("INCIDENT_WORK");
      await doStep(admin,"/tickets/change-status",{ticket_id:first.incident.id,new_status:"assigned"},200);
      await doStep(admin,"/tickets/change-status",{ticket_id:first.incident.id,new_status:"in_progress"},200);
      await doStep(admin,"/tickets/complete",{ticket_id:first.incident.id},200);
      expect((await doStep(firstUser,"/tickets/get",{ticket_id:first.request.id},200)).ticket.status).toBe("CANCELED");
      expect((await doStep(secondUser,"/tickets/get",{ticket_id:second.request.id},200)).ticket.status).toBe("DONE");
    } finally {
      try {
        if (secondUser) deleteEphemeralAccount(secondUser);
      } finally {
        deleteEphemeralAccount(firstUser);
      }
    }
  });

  test("диспетчер явно создаёт две работы: инцидент ждёт выполнения обеих", async ({
    request,
  }) => {
    const latitude = -65.4321;
    const longitude = 12.3456;
    const createRequest = async (title: string) =>
      callGateway(request, admin, "/tickets/requests/create", {
        department_id: departmentID,
        category_id: categoryID,
        title,
        description: "e2e incident aggregation",
        intake_kind: "WORK_PART",
        priority: "HIGH",
        address: "E2E isolated location",
        latitude,
        longitude,
      });

    const first = await createRequest(`E2E incident first ${suffix}`);
    expect(first.response.status(), JSON.stringify(first.body)).toBe(201);
    expect(first.body.duplicate_matched).toBe(false);

    const second = await createRequest(`E2E incident second ${suffix}`);
    expect(second.response.status(), JSON.stringify(second.body)).toBe(201);
    expect(second.body.duplicate_matched).toBe(true);
    expect(second.body.incident.id).toBe(first.body.incident.id);
    expect(second.body.request.id).not.toBe(first.body.request.id);

    const incidentID = first.body.incident.id as string;
    const requestIDs = [
      first.body.request.id,
      second.body.request.id,
    ] as string[];
    ticketIDs.push(incidentID, ...requestIDs);

    const moveToInProgress = async (ticketID: string) => {
      expect(
        (
          await callGateway(request, admin, "/tickets/change-status", {
            ticket_id: ticketID,
            new_status: "assigned",
            comment: "e2e aggregate",
          })
        ).response.status(),
      ).toBe(200);
      expect(
        (
          await callGateway(request, admin, "/tickets/change-status", {
            ticket_id: ticketID,
            new_status: "in_progress",
            comment: "e2e aggregate",
          })
        ).response.status(),
      ).toBe(200);
    };

    // SUMMARY is an aggregate; only work items have an assigned/in-progress state.
    await moveToInProgress(requestIDs[0]);
    await moveToInProgress(requestIDs[1]);

    const premature = await callGateway(request, admin, "/tickets/complete", {
      ticket_id: incidentID,
      comment: "must wait for request parts",
    });
    expect(premature.response.status(), JSON.stringify(premature.body)).toBe(
      409,
    );

    expect(
      (
        await callGateway(request, admin, "/tickets/complete", {
          ticket_id: requestIDs[0],
          comment: "first part done",
        })
      ).response.status(),
    ).toBe(200);
    const afterFirst = await callGateway(request, admin, "/tickets/get", {
      ticket_id: incidentID,
    });
    expect(afterFirst.body.ticket.status).toBe("NEW");

    expect(
      (
        await callGateway(request, admin, "/tickets/complete", {
          ticket_id: requestIDs[1],
          comment: "second part done",
        })
      ).response.status(),
    ).toBe(200);
    const completed = await callGateway(request, admin, "/tickets/get", {
      ticket_id: incidentID,
    });
    expect(completed.body.ticket.status).toBe("DONE");
    expect(
      queryTicketPostgres(
        `SELECT count(*) FROM tickets WHERE incident_id='${incidentID}' AND ticket_type='REQUEST' AND status='DONE'`,
      ),
    ).toBe("2");
    expect(
      queryTicketPostgres(
        `SELECT status FROM tickets WHERE id='${incidentID}' AND ticket_type='INCIDENT'`,
      ),
    ).toBe("DONE");
  });

  test("integration register + public request проверяют secret и идемпотентность записи", async ({
    request,
  }) => {
    const clientID = `e2e-${suffix}`;
    const registered = await callGateway(
      request,
      admin,
      "/tickets/integrations/register",
      { name: "E2E", client_id: clientID, allowed_department_id: departmentID },
    );
    expect(registered.response.status(), JSON.stringify(registered.body)).toBe(
      201,
    );
    integrationIDs.push(registered.body.integration.id);
    expect(
      queryTicketPostgres(
        `SELECT client_id FROM ticket_integrations WHERE id='${registered.body.integration.id}'`,
      ),
    ).toBe(clientID);

    const externalID = `external-${suffix}`;
    const invalidBefore = queryTicketPostgres(
      `SELECT count(*) FROM tickets WHERE external_id='${externalID}'`,
    );
    const rejected = await callGateway(
      request,
      undefined,
      "/integrations/tickets/requests",
      {
        client_id: clientID,
        secret: "wrong",
        external_id: externalID,
        department_id: departmentID,
        category_id: categoryID,
        user_id: admin.userID,
        title: "E2E external",
        description: "e2e",
        priority: "HIGH",
        address: "Москва",
        latitude: 55.76,
        longitude: 37.61,
      },
    );
    expect([401, 403]).toContain(rejected.response.status());
    expect(
      queryTicketPostgres(
        `SELECT count(*) FROM tickets WHERE external_id='${externalID}'`,
      ),
    ).toBe(invalidBefore);
    const accepted = await callGateway(
      request,
      undefined,
      "/integrations/tickets/requests",
      {
        client_id: clientID,
        secret: registered.body.secret,
        external_id: externalID,
        department_id: departmentID,
        category_id: categoryID,
        user_id: admin.userID,
        title: "E2E external",
        description: "e2e",
        priority: "HIGH",
        address: "Москва",
        latitude: 55.76,
        longitude: 37.61,
      },
    );
    expect(accepted.response.status(), JSON.stringify(accepted.body)).toBe(201);
    ticketIDs.push(accepted.body.incident.id, accepted.body.request.id);
    expect(
      queryTicketPostgres(
        `SELECT count(*) FROM tickets WHERE external_id='${externalID}'`,
      ),
    ).toBe("1");
  });

  test("integration list/set-active/rotate-secret сохраняют права, активность и замену секрета", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const clientID = `e2e-management-${suffix}`;
    const registered = await callGateway(
      request,
      admin,
      "/tickets/integrations/register",
      {
        name: "E2E management",
        client_id: clientID,
        allowed_department_id: departmentID,
      },
    );
    expect(registered.response.status()).toBe(201);
    const integrationID = registered.body.integration.id as string;
    const oldSecret = registered.body.secret as string;
    integrationIDs.push(integrationID);
    const storedState = () =>
      queryTicketPostgres(
        `SELECT is_active||'|'||secret_hash FROM ticket_integrations WHERE id='${integrationID}'`,
      );
    const oldHash = createHash("sha256").update(oldSecret).digest("hex");
    expect(storedState()).toBe(`true|${oldHash}`);

    const listed = await callGateway(request, admin, "/tickets/integrations/list", {
      limit: 100,
      offset: 0,
    });
    expect(listed.response.status()).toBe(200);
    expect(listed.body.total).toBeGreaterThanOrEqual(1);
    expect(listed.body.integrations).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: integrationID,
          client_id: clientID,
          is_active: true,
          secret_prefix: oldSecret.slice(0, 12),
        }),
      ]),
    );
    for (const integration of listed.body.integrations) {
      expect(integration).not.toHaveProperty("secret");
      expect(integration).not.toHaveProperty("secret_hash");
    }

    const user = await createEphemeralAccount(request, "user");
    try {
      for (const [path, data] of [
        ["/tickets/integrations/list", { limit: 100, offset: 0 }],
        [
          "/tickets/integrations/set-active",
          { integration_id: integrationID, is_active: false },
        ],
        [
          "/tickets/integrations/rotate-secret",
          { integration_id: integrationID },
        ],
      ] as const) {
        expect(
          (await callGateway(request, user, path, data)).response.status(),
          path,
        ).toBe(403);
        expect(storedState()).toBe(`true|${oldHash}`);
      }
    } finally {
      deleteEphemeralAccount(user);
    }

    expect(
      (
        await callGateway(request, admin, "/tickets/integrations/list", { limit: 101 })
      ).response.status(),
    ).toBe(400);
    expect(
      (
        await callGateway(request, admin, "/tickets/integrations/set-active", {
          integration_id: integrationID,
        })
      ).response.status(),
    ).toBe(400);
    expect(
      (
        await callGateway(request, admin, "/tickets/integrations/rotate-secret", {
          integration_id: "invalid",
        })
      ).response.status(),
    ).toBe(400);
    expect(storedState()).toBe(`true|${oldHash}`);

    const disabled = await callGateway(
      request,
      admin,
      "/tickets/integrations/set-active",
      { integration_id: integrationID, is_active: false },
    );
    expect(disabled.response.status()).toBe(200);
    expect(disabled.body.integration.is_active).toBe(false);
    expect(storedState()).toBe(`false|${oldHash}`);

    const externalID = `external-management-${suffix}`;
    const externalRequest = {
      client_id: clientID,
      secret: oldSecret,
      external_id: externalID,
      department_id: departmentID,
      category_id: categoryID,
      user_id: admin.userID,
      title: "E2E managed integration",
      description: "e2e",
      priority: "HIGH",
      address: "E2E isolated location",
      latitude: -63.1234,
      longitude: 10 + Math.random(),
    };
    const requestCount = () =>
      queryTicketPostgres(
        `SELECT count(*) FROM tickets WHERE external_system_id='${integrationID}'`,
      );
    expect(requestCount()).toBe("0");
    expect(
      (
        await callGateway(
          request,
          undefined,
          "/integrations/tickets/requests",
          externalRequest,
        )
      ).response.status(),
    ).toBe(409);
    expect(requestCount()).toBe("0");

    const rotated = await callGateway(
      request,
      admin,
      "/tickets/integrations/rotate-secret",
      { integration_id: integrationID },
    );
    expect(rotated.response.status()).toBe(200);
    const newSecret = rotated.body.secret as string;
    expect(newSecret).toMatch(/^tki_/);
    expect(newSecret).not.toBe(oldSecret);
    expect(rotated.body.integration.is_active).toBe(false);
    const newHash = createHash("sha256").update(newSecret).digest("hex");
    expect(storedState()).toBe(`false|${newHash}`);
    expect(
      (
        await callGateway(request, undefined, "/integrations/tickets/requests", {
          ...externalRequest,
          secret: newSecret,
        })
      ).response.status(),
    ).toBe(409);
    expect(requestCount()).toBe("0");

    const enabled = await callGateway(
      request,
      admin,
      "/tickets/integrations/set-active",
      { integration_id: integrationID, is_active: true },
    );
    expect(enabled.response.status()).toBe(200);
    expect(enabled.body.integration.is_active).toBe(true);
    expect(storedState()).toBe(`true|${newHash}`);
    expect(
      (
        await callGateway(
          request,
          undefined,
          "/integrations/tickets/requests",
          externalRequest,
        )
      ).response.status(),
    ).toBe(401);
    expect(requestCount()).toBe("0");

    const accepted = await callGateway(
      request,
      undefined,
      "/integrations/tickets/requests",
      { ...externalRequest, secret: newSecret },
    );
    expect(accepted.response.status()).toBe(201);
    ticketIDs.push(accepted.body.request.id);
    if (!accepted.body.duplicate_matched)
      ticketIDs.push(accepted.body.incident.id);
    expect(requestCount()).toBe("1");
    expect(
      queryTicketPostgres(
        `SELECT last_used_at IS NOT NULL FROM ticket_integrations WHERE id='${integrationID}'`,
      ),
    ).toBe("t");
    const repeated = await callGateway(
      request,
      undefined,
      "/integrations/tickets/requests",
      { ...externalRequest, secret: newSecret },
    );
    expect(repeated.response.status()).toBe(201);
    expect(repeated.body.request.id).toBe(accepted.body.request.id);
    expect(repeated.body.incident.id).toBe(accepted.body.incident.id);
    expect(requestCount()).toBe("1");
  });
});
