"use client";

/* eslint-disable prefer-const, jsx-a11y/label-has-associated-control, react-hooks/set-state-in-effect */

import { FormEvent, useEffect, useState } from "react";
import { api, type Session } from "@/shared/api";
import { config } from "@/shared/config";
import type { Role } from "@/entities/user";
import {
  defaultBrigades,
  loadBrigades,
  publishBrigades,
  type BrigadeRecord,
} from "@/entities/brigade";
import { IntegrationManagement } from "@/features/manage-integrations";

type Department = {
  id: string;
  name: string;
  description: string;
  status: string;
};
type Brigade = BrigadeRecord;
type Person = {
  id: string;
  user_profile_id?: string;
  work_profile_id?: string;
  full_name: string;
  email: string;
  position: "dispatcher" | "worker";
  department_id: string;
  brigade_id?: string;
  member_id?: string;
  member_role?: "lead" | "technician";
  status: string;
  schedule_days: string;
  schedule_start: string;
  schedule_end: string;
};
type Modal =
  | "new-person"
  | "new-brigade"
  | "new-department"
  | "person"
  | "brigade"
  | "department"
  | "members"
  | null;

const departmentsSeed: Department[] = [
  {
    id: "dep-roads",
    name: "Дорожное хозяйство",
    description: "Дороги и городское освещение",
    status: "ACTIVE",
  },
  {
    id: "dep-utilities",
    name: "Городское хозяйство",
    description: "ЖКХ и аварийные работы",
    status: "ACTIVE",
  },
];
const peopleSeed: Person[] = [
  {
    id: "u-101",
    full_name: "Алексей Воронов",
    email: "voronov@city.local",
    position: "dispatcher",
    department_id: "dep-roads",
    status: "ACTIVE",
    schedule_days: "Пн–Пт",
    schedule_start: "08:00",
    schedule_end: "17:00",
  },
  {
    id: "u-102",
    full_name: "Сергей Петров",
    email: "petrov@city.local",
    position: "worker",
    department_id: "dep-utilities",
    brigade_id: "b-14",
    status: "AVAILABLE",
    schedule_days: "2/2",
    schedule_start: "08:00",
    schedule_end: "20:00",
  },
  {
    id: "u-103",
    full_name: "Никита Смирнов",
    email: "smirnov@city.local",
    position: "worker",
    department_id: "dep-roads",
    brigade_id: "b-07",
    status: "ON_SHIFT",
    schedule_days: "Пн–Пт",
    schedule_start: "09:00",
    schedule_end: "18:00",
  },
];

export function ManagementPage({
  session,
  role,
  onNotice,
}: {
  session: Session;
  role: Role;
  onNotice: (text: string) => void;
}) {
  const [tab, setTab] = useState<
    "people" | "brigades" | "departments" | "integrations"
  >("people");
  const [departments, setDepartments] = useState(departmentsSeed),
    [brigades, setBrigades] = useState<Brigade[]>(
      () => loadBrigades() || defaultBrigades,
    ),
    [people, setPeople] = useState(peopleSeed);
  const [peopleFilters, setPeopleFilters] = useState({
    query: "",
    department_id: "",
    status: "",
    sort_by: "full_name",
    sort_order: "asc",
  });
  const [brigadeFilters, setBrigadeFilters] = useState({
    query: "",
    department_id: "",
    status: "",
    specialization: "",
    sort_by: "name",
    sort_order: "asc",
  });
  const [departmentFilters, setDepartmentFilters] = useState({
    query: "",
    status: "",
    sort_by: "name",
    sort_order: "asc",
  });
  const [person, setPerson] = useState<Person>(),
    [brigade, setBrigade] = useState<Brigade>(),
    [department, setDepartment] = useState<Department>();
  const [modal, setModal] = useState<Modal>(null);
  const demo = session.accessToken === "demo";
  const scopeDepartment =
    role === "dispatcher" ? session.user?.department_id || "" : "";
  useEffect(() => publishBrigades(brigades), [brigades]);
  useEffect(() => {
    if (demo) {
      setDepartments(
        scopeDepartment
          ? departmentsSeed.filter((item) => item.id === scopeDepartment)
          : departmentsSeed,
      );
      setBrigades(
        scopeDepartment
          ? defaultBrigades.filter(
              (item) => item.department_id === scopeDepartment,
            )
          : defaultBrigades,
      );
      setPeople(
        scopeDepartment
          ? peopleSeed.filter((item) => item.department_id === scopeDepartment)
          : peopleSeed,
      );
      return;
    }
    let active = true;
    (async () => {
      try {
        const departmentPayload = {
          limit: 100,
          offset: 0,
          ...(tab === "departments" && departmentFilters.status
            ? { status: departmentFilters.status }
            : {}),
          ...(tab === "departments"
            ? {
                sort_by: departmentFilters.sort_by,
                sort_order: departmentFilters.sort_order,
              }
            : {}),
        };
        const brigadePayload = {
          limit: 100,
          offset: 0,
          ...(scopeDepartment ||
          (tab === "brigades" && brigadeFilters.department_id)
            ? { department_id: scopeDepartment || brigadeFilters.department_id }
            : {}),
          ...(tab === "brigades" && brigadeFilters.status
            ? { status: brigadeFilters.status }
            : {}),
          ...(tab === "brigades" && brigadeFilters.specialization
            ? { specialization: brigadeFilters.specialization }
            : {}),
          ...(tab === "brigades"
            ? {
                sort_by: brigadeFilters.sort_by,
                sort_order: brigadeFilters.sort_order,
              }
            : {}),
        };
        const profilePayload = {
          limit: 100,
          offset: 0,
          ...(scopeDepartment ||
          (tab === "people" && peopleFilters.department_id)
            ? { department_id: scopeDepartment || peopleFilters.department_id }
            : {}),
          ...(tab === "people" && peopleFilters.query
            ? { query: peopleFilters.query }
            : {}),
          ...(tab === "people" && peopleFilters.status
            ? { status: peopleFilters.status }
            : {}),
          ...(tab === "people"
            ? {
                sort_by: peopleFilters.sort_by,
                sort_order: peopleFilters.sort_order,
              }
            : {}),
        };
        const [departmentResult, brigadeResult, profileResult] =
          await Promise.all([
            api<{ departments: Department[] }>(
              config.endpoints.departmentsList,
              departmentPayload,
              "GET",
              session.accessToken,
            ),
            api<{ brigades: Brigade[] }>(
              config.endpoints.brigadesList,
              brigadePayload,
              "GET",
              session.accessToken,
            ),
            api<{
              work_profiles: Array<{
                work_profile: {
                  id: string;
                  user_profile_id: string;
                  department_id: string;
                  position: string;
                  status: string;
                };
                user_profile: {
                  id: string;
                  user_id: string;
                  full_name: string;
                };
              }>;
            }>(
              config.endpoints.workProfilesList,
              profilePayload,
              "GET",
              session.accessToken,
            ),
          ]);
        const loadedBrigades = (brigadeResult.brigades || []).filter(
          (item) => !scopeDepartment || item.department_id === scopeDepartment,
        );
        const memberEntries = await Promise.all(
          loadedBrigades.map(async (item) => {
            const result = await api<{
              members: Array<{
                id: string;
                user_id: string;
                role: string;
                active: boolean;
              }>;
            }>(
              config.endpoints.brigadeMembersList,
              { brigade_id: item.id, active: true, limit: 100, offset: 0 },
              "GET",
              session.accessToken,
            );
            return [item.id, result.members || []] as const;
          }),
        );
        const scheduleEntries = await Promise.all(
          loadedBrigades.map(async (item) => {
            const result = await api<{
              schedule: Array<{
                day_of_week: number;
                starts_at: string;
                ends_at: string;
              }>;
            }>(
              config.endpoints.brigadeSchedulesList,
              { brigade_id: item.id, active: true },
              "GET",
              session.accessToken,
            );
            return [item.id, result.schedule || []] as const;
          }),
        );
        const schedulesByBrigade = Object.fromEntries(scheduleEntries);
        const loadedPeople = (profileResult.work_profiles || [])
          .map((details) => {
            const membership = memberEntries
                .flatMap(([brigadeId, members]) =>
                  members.map((member) => ({ brigadeId, ...member })),
                )
                .find(
                  (member) => member.user_id === details.user_profile.user_id,
                ),
              schedule = membership
                ? schedulesByBrigade[membership.brigadeId]?.[0]
                : undefined;
            return {
              id: details.user_profile.user_id,
              user_profile_id: details.user_profile.id,
              work_profile_id: details.work_profile.id,
              full_name: details.user_profile.full_name,
              email: details.user_profile.user_id,
              position: /диспетчер|dispatcher/i.test(
                details.work_profile.position,
              )
                ? ("dispatcher" as const)
                : ("worker" as const),
              department_id: details.work_profile.department_id,
              brigade_id: membership?.brigadeId,
              member_id: membership?.id,
              member_role: membership?.role?.toLowerCase().includes("lead")
                ? ("lead" as const)
                : ("technician" as const),
              status: details.work_profile.status,
              schedule_days: schedule ? "График бригады" : "Не задан",
              schedule_start: schedule?.starts_at?.slice(0, 5) || "—",
              schedule_end: schedule?.ends_at?.slice(0, 5) || "—",
            };
          })
          .filter(
            (item) =>
              !scopeDepartment || item.department_id === scopeDepartment,
          );
        if (active) {
          setDepartments(
            (departmentResult.departments || []).filter(
              (item) => !scopeDepartment || item.id === scopeDepartment,
            ),
          );
          setBrigades(loadedBrigades);
          setPeople(loadedPeople);
        }
      } catch (error) {
        if (active)
          onNotice(
            error instanceof Error
              ? error.message
              : "Не удалось загрузить данные управления",
          );
      }
    })();
    return () => {
      active = false;
    };
  }, [
    brigadeFilters,
    departmentFilters,
    demo,
    onNotice,
    peopleFilters,
    scopeDepartment,
    session.accessToken,
    tab,
  ]);

  async function saveDepartment(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const d = new FormData(e.currentTarget),
      editing = modal === "department" && department;
    let item: Department = {
      id: editing ? department.id : `dep-${Date.now()}`,
      name: String(d.get("name")),
      description: String(d.get("description")),
      status: String(d.get("status") || "ACTIVE"),
    };
    if (!demo) {
      const r = await api<{ department: Department }>(
        editing
          ? config.endpoints.departmentsUpdate
          : config.endpoints.departmentsCreate,
        editing ? { ...item, status: item.status?.toLowerCase() } : { name: item.name, description: item.description },
        editing ? "PATCH" : "POST",
        session.accessToken,
      );
      item = r.department;
    }
    setDepartments((v) =>
      editing ? v.map((x) => (x.id === item.id ? item : x)) : [...v, item],
    );
    setModal(null);
    onNotice(`Департамент «${item.name}» сохранён`);
  }
  async function saveBrigade(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const d = new FormData(e.currentTarget),
      editing = modal === "brigade" && brigade;
    let item: Brigade = {
      id: editing ? brigade.id : `b-${Date.now()}`,
      department_id: String(d.get("department_id")),
      name: String(d.get("name")),
      description: String(d.get("description")),
      specialization: String(d.get("specialization")),
      status: editing ? brigade.status : "AVAILABLE",
    };
    if (!demo) {
      const payload = editing
        ? {
            id: item.id,
            name: item.name,
            description: item.description,
            specialization: item.specialization,
          }
        : item;
      const r = await api<{ brigade: Brigade }>(
        editing
          ? config.endpoints.brigadesUpdate
          : config.endpoints.brigadesCreate,
        payload,
        editing ? "PATCH" : "POST",
        session.accessToken,
      );
      item = { ...item, ...r.brigade };
    }
    setBrigades((v) =>
      editing ? v.map((x) => (x.id === item.id ? item : x)) : [...v, item],
    );
    setModal(null);
    onNotice(`Бригада «${item.name}» сохранена`);
  }
  async function savePerson(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const d = new FormData(e.currentTarget),
      editing = modal === "person" && person;
    let item: Person = {
      id: editing ? person.id : `u-${Date.now()}`,
      user_profile_id: editing ? person.user_profile_id : undefined,
      work_profile_id: editing ? person.work_profile_id : undefined,
      full_name: String(d.get("full_name")),
      email: String(d.get("email")),
      position: String(d.get("position")) as Person["position"],
      department_id: String(d.get("department_id")),
      brigade_id: String(d.get("brigade_id")) || undefined,
      member_id: editing ? person.member_id : undefined,
      status: editing ? person.status : "ACTIVE",
      schedule_days: String(d.get("schedule_days")),
      schedule_start: String(d.get("schedule_start")),
      schedule_end: String(d.get("schedule_end")),
    };
    if (!demo && !editing) {
      const u = await api<{ user_id: string }>(config.endpoints.register, {
        email: item.email,
        password: String(d.get("password")),
        username: item.email.split("@")[0],
      });
      item.id = u.user_id;
      const p = await api<{ user_profile: { id: string } }>(
        config.endpoints.userProfilesCreate,
        {
          user_id: item.id,
          full_name: item.full_name,
          preferred_contact_method: "email",
        },
        "POST",
        session.accessToken,
      );
      item.user_profile_id = p.user_profile.id;
      const w = await api<{ details: { work_profile: { id: string } } }>(
        config.endpoints.workProfilesCreate,
        {
          user_profile_id: p.user_profile.id,
          department_id: item.department_id,
          position: item.position === "dispatcher" ? "Диспетчер" : "Рабочий",
        },
        "POST",
        session.accessToken,
      );
      item.work_profile_id = w.details.work_profile.id;
      if (item.brigade_id) {
        const m = await api<{ member: { id: string } }>(
          config.endpoints.brigadeMembersAdd,
          {
            brigade_id: item.brigade_id,
            user_id: item.id,
            role: "technician",
            changed_by_user_id: session.user?.user_id,
          },
          "POST",
          session.accessToken,
        );
        item.member_id = m.member.id;
      }
    } else if (!demo && editing) {
      if (item.user_profile_id)
        await api(
          config.endpoints.userProfilesUpdate,
          { id: item.user_profile_id, full_name: item.full_name },
          "PATCH",
          session.accessToken,
        );
      if (item.work_profile_id) {
        await api(
          config.endpoints.workProfilesUpdate,
          {
            id: item.work_profile_id,
            position: item.position === "dispatcher" ? "Диспетчер" : "Рабочий",
          },
          "PATCH",
          session.accessToken,
        );
        if (item.department_id !== person.department_id)
          await api(
            config.endpoints.workProfilesChangeDepartment,
            {
              id: item.work_profile_id,
              department_id: item.department_id,
              reason: "Изменено администратором",
            },
            "PATCH",
            session.accessToken,
          );
      }
      if (person.brigade_id !== item.brigade_id) {
        if (person.brigade_id && person.member_id)
          await api(
            config.endpoints.brigadeMembersRemove,
            {
              brigade_id: person.brigade_id,
              member_id: person.member_id,
              reason: "Перевод сотрудника",
              changed_by_user_id: session.user?.user_id,
            },
            "DELETE",
            session.accessToken,
          );
        if (item.brigade_id) {
          const m = await api<{ member: { id: string } }>(
            config.endpoints.brigadeMembersAdd,
            {
              brigade_id: item.brigade_id,
              user_id: item.id,
              role: "technician",
              changed_by_user_id: session.user?.user_id,
            },
            "POST",
            session.accessToken,
          );
          item.member_id = m.member.id;
        } else item.member_id = undefined;
      }
    }
    if (
      !demo &&
      item.brigade_id &&
      item.schedule_start !== "—" &&
      item.schedule_end !== "—"
    ) {
      const days =
        item.schedule_days === "Ежедневно"
          ? [1, 2, 3, 4, 5, 6, 7]
          : [1, 2, 3, 4, 5];
      await api(
        config.endpoints.brigadeSchedulesSet,
        {
          brigade_id: item.brigade_id,
          items: days.map((day) => ({
            day_of_week: day,
            starts_at: item.schedule_start,
            ends_at: item.schedule_end,
            timezone: "Europe/Moscow",
          })),
        },
        "PUT",
        session.accessToken,
      );
    }
    setPeople((v) =>
      editing ? v.map((x) => (x.id === item.id ? item : x)) : [...v, item],
    );
    setPerson(item);
    setModal(null);
    onNotice(`${item.full_name}: данные и график сохранены`);
  }
  async function saveMembers(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!brigade) return;
    const data = new FormData(e.currentTarget),
      chosen = new Set(data.getAll("members").map(String)),
      lead = String(data.get("lead") || ""),
      candidates = people.filter(
        (p) =>
          p.position === "worker" && p.department_id === brigade.department_id,
      );
    if (lead) chosen.add(lead);
    if (!demo)
      for (const p of candidates) {
        if (chosen.has(p.id) && p.brigade_id !== brigade.id) {
          const r = await api<{ member: { id: string } }>(
            config.endpoints.brigadeMembersAdd,
            {
              brigade_id: brigade.id,
              user_id: p.id,
              role: p.id === lead ? "lead" : "technician",
              changed_by_user_id: session.user?.user_id,
            },
            "POST",
            session.accessToken,
          );
          p.member_id = r.member.id;
        } else if (
          !chosen.has(p.id) &&
          p.brigade_id === brigade.id &&
          p.member_id
        )
          await api(
            config.endpoints.brigadeMembersRemove,
            {
              brigade_id: brigade.id,
              member_id: p.member_id,
              reason: "Изменение состава",
              changed_by_user_id: session.user?.user_id,
            },
            "DELETE",
            session.accessToken,
          );
        else if (
          chosen.has(p.id) &&
          p.brigade_id === brigade.id &&
          p.member_id
        ) {
          const nextRole = p.id === lead ? "lead" : "technician";
          if (p.member_role !== nextRole)
            await api(
              config.endpoints.brigadeMembersRole,
              {
                brigade_id: brigade.id,
                member_id: p.member_id,
                role: nextRole,
                changed_by_user_id: session.user?.user_id,
              },
              "PATCH",
              session.accessToken,
            );
        }
      }
    setPeople((v) =>
      v.map((p) =>
        candidates.some((c) => c.id === p.id)
          ? {
              ...p,
              brigade_id: chosen.has(p.id)
                ? brigade.id
                : p.brigade_id === brigade.id
                  ? undefined
                  : p.brigade_id,
              member_role: chosen.has(p.id)
                ? p.id === lead
                  ? "lead"
                  : "technician"
                : undefined,
            }
          : p,
      ),
    );
    setModal(null);
    onNotice(`Состав и руководитель «${brigade.name}» обновлены`);
  }
  async function toggle(p: Person) {
    const status = p.status === "SUSPENDED" ? "ACTIVE" : "SUSPENDED",
      next = { ...p, status };
    if (!demo && p.work_profile_id)
      await api(
        config.endpoints.workProfilesStatus,
        {
          id: p.work_profile_id,
          status,
          reason: "Изменено из панели управления",
        },
        "PATCH",
        session.accessToken,
      );
    setPeople((v) => v.map((x) => (x.id === p.id ? next : x)));
    setPerson(next);
    onNotice(`${p.full_name}: статус изменён`);
  }
  async function changeBrigadeStatus(b: Brigade, status: string) {
    if (!demo)
      await api(
        config.endpoints.brigadesStatus,
        {
          brigade_id: b.id,
          status,
          reason: "Изменено из панели управления",
          changed_by_user_id: session.user?.user_id,
        },
        "PATCH",
        session.accessToken,
      );
    setBrigades((v) => v.map((x) => (x.id === b.id ? { ...x, status } : x)));
    onNotice(`${b.name}: статус изменён`);
  }
  async function changeLead(b: Brigade, userId: string) {
    const members = people.filter((p) => p.brigade_id === b.id);
    if (!demo)
      for (const p of members) {
        if (!p.member_id) continue;
        const next = p.id === userId ? "lead" : "technician";
        if (p.member_role !== next)
          await api(
            config.endpoints.brigadeMembersRole,
            {
              brigade_id: b.id,
              member_id: p.member_id,
              role: next,
              changed_by_user_id: session.user?.user_id,
            },
            "PATCH",
            session.accessToken,
          );
      }
    setPeople((v) =>
      v.map((p) =>
        p.brigade_id === b.id
          ? { ...p, member_role: p.id === userId ? "lead" : "technician" }
          : p,
      ),
    );
    onNotice(`${b.name}: руководитель назначен`);
  }
  async function retireBrigade(b: Brigade, archive = false) {
    if (!demo)
      await api(
        archive
          ? config.endpoints.brigadesArchive
          : config.endpoints.brigadesDeactivate,
        {
          id: b.id,
          reason: archive
            ? "Архивировано администратором"
            : "Деактивировано администратором",
          changed_by_user_id: session.user?.user_id,
        },
        "POST",
        session.accessToken,
      );
    setBrigades((v) =>
      v.map((x) =>
        x.id === b.id ? { ...x, status: archive ? "ARCHIVED" : "INACTIVE" } : x,
      ),
    );
    onNotice(`${b.name}: ${archive ? "перенесена в архив" : "деактивирована"}`);
  }
  async function deleteDepartment(d: Department) {
    if (
      brigades.some((b) => b.department_id === d.id) ||
      people.some((p) => p.department_id === d.id)
    ) {
      onNotice("Сначала переведите сотрудников и бригады в другой департамент");
      return;
    }
    if (!demo)
      await api(
        config.endpoints.departmentsDelete,
        { id: d.id },
        "DELETE",
        session.accessToken,
      );
    setDepartments((v) => v.filter((x) => x.id !== d.id));
    setDepartment(undefined);
    onNotice(`Департамент «${d.name}» удалён`);
  }
  const editPerson = (p: Person) => {
      setPerson(p);
      setModal("person");
    },
    editBrigade = (b: Brigade, m: Modal) => {
      setBrigade(b);
      setModal(m);
    },
    editDepartment = (d: Department) => {
      setDepartment(d);
      setModal("department");
    };
  const scheduleFields = (p?: Person) => (
    <div className="schedule-fields">
      <label>
        График
        <select
          name="schedule_days"
          defaultValue={
            p?.schedule_days === "График бригады"
              ? "Пн–Пт"
              : p?.schedule_days || "Пн–Пт"
          }
        >
          <option>Пн–Пт</option>
          <option>Ежедневно</option>
        </select>
      </label>
      <label>
        Начало
        <input
          type="time"
          name="schedule_start"
          defaultValue={
            p?.schedule_start && p.schedule_start !== "—"
              ? p.schedule_start
              : "09:00"
          }
        />
      </label>
      <label>
        Конец
        <input
          type="time"
          name="schedule_end"
          defaultValue={
            p?.schedule_end && p.schedule_end !== "—" ? p.schedule_end : "18:00"
          }
        />
      </label>
    </div>
  );
  const visiblePeople = people.filter(
    (item) =>
      (!scopeDepartment || item.department_id === scopeDepartment) &&
      (!peopleFilters.query ||
        `${item.full_name} ${item.email}`
          .toLowerCase()
          .includes(peopleFilters.query.toLowerCase())) &&
      (!(scopeDepartment || peopleFilters.department_id) ||
        item.department_id ===
          (scopeDepartment || peopleFilters.department_id)) &&
      (!peopleFilters.status ||
        item.status.toLowerCase() === peopleFilters.status),
  );
  const visibleBrigades = brigades.filter(
    (item) =>
      (!scopeDepartment || item.department_id === scopeDepartment) &&
      (!brigadeFilters.query ||
        `${item.name} ${item.id} ${item.description} ${item.specialization}`
          .toLowerCase()
          .includes(brigadeFilters.query.toLowerCase())) &&
      (!(scopeDepartment || brigadeFilters.department_id) ||
        item.department_id ===
          (scopeDepartment || brigadeFilters.department_id)) &&
      (!brigadeFilters.status ||
        item.status.toLowerCase() === brigadeFilters.status) &&
      (!brigadeFilters.specialization ||
        item.specialization
          .toLowerCase()
          .includes(brigadeFilters.specialization.toLowerCase())),
  );
  const visibleDepartments = departments.filter(
    (item) =>
      (!scopeDepartment || item.id === scopeDepartment) &&
      (!departmentFilters.query ||
        `${item.name} ${item.id} ${item.description}`
          .toLowerCase()
          .includes(departmentFilters.query.toLowerCase())) &&
      (!departmentFilters.status ||
        item.status.toLowerCase() === departmentFilters.status),
  );

  return (
    <section className="management-page">
      <div className="management-head">
        <div>
          <span className="eyebrow">
            {role === "admin" ? "Администрирование" : "Диспетчерская"}
          </span>
          <h2>Управление системой</h2>
          <p>
            Структура служб, состав бригад, сотрудники и внешние API-клиенты.
          </p>
        </div>
        {tab !== "integrations" && (
          <div className="management-actions">
            {role === "admin" && (
              <button
                className="ghost"
                onClick={() => setModal("new-department")}
              >
                + Департамент
              </button>
            )}
            <button className="ghost" onClick={() => setModal("new-brigade")}>
              + Бригада
            </button>
            <button className="primary" onClick={() => setModal("new-person")}>
              + Сотрудник
            </button>
          </div>
        )}
      </div>
      <div className="management-tabs">
        <button
          className={tab === "people" ? "active" : ""}
          onClick={() => setTab("people")}
        >
          Сотрудники <b>{visiblePeople.length}</b>
        </button>
        <button
          className={tab === "brigades" ? "active" : ""}
          onClick={() => setTab("brigades")}
        >
          Бригады <b>{visibleBrigades.length}</b>
        </button>
        {role === "admin" && (
          <>
            <button
              className={tab === "departments" ? "active" : ""}
              onClick={() => setTab("departments")}
            >
              Департаменты <b>{visibleDepartments.length}</b>
            </button>
            <button
              className={tab === "integrations" ? "active" : ""}
              onClick={() => setTab("integrations")}
            >
              Интеграции
            </button>
          </>
        )}
      </div>
      {tab === "people" && (
        <div className="management-filters">
          <label className="filter-search">
            Поиск
            <input
              value={peopleFilters.query}
              onChange={(e) =>
                setPeopleFilters((v) => ({ ...v, query: e.target.value }))
              }
              placeholder="ФИО или email"
            />
          </label>
          <label>
            Департамент
            <select
              value={scopeDepartment || peopleFilters.department_id}
              disabled={Boolean(scopeDepartment)}
              onChange={(e) =>
                setPeopleFilters((v) => ({
                  ...v,
                  department_id: e.target.value,
                }))
              }
            >
              <option value="">Все</option>
              {departments.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Статус
            <select
              value={peopleFilters.status}
              onChange={(e) =>
                setPeopleFilters((v) => ({ ...v, status: e.target.value }))
              }
            >
              <option value="">Все</option>
              <option value="active">Активен</option>
              <option value="on_shift">На смене</option>
              <option value="off_shift">Не на смене</option>
              <option value="inactive">Неактивен</option>
              <option value="suspended">Приостановлен</option>
            </select>
          </label>
          <label>
            Сортировка
            <select
              value={`${peopleFilters.sort_by}:${peopleFilters.sort_order}`}
              onChange={(e) => {
                const [sort_by, sort_order] = e.target.value.split(":");
                setPeopleFilters((v) => ({ ...v, sort_by, sort_order }));
              }}
            >
              <option value="full_name:asc">Имя А–Я</option>
              <option value="full_name:desc">Имя Я–А</option>
              <option value="status:asc">По статусу</option>
              <option value="position:asc">По должности</option>
              <option value="created_at:desc">Сначала новые</option>
            </select>
          </label>
          <button
            onClick={() =>
              setPeopleFilters({
                query: "",
                department_id: "",
                status: "",
                sort_by: "full_name",
                sort_order: "asc",
              })
            }
          >
            Сбросить
          </button>
        </div>
      )}
      {tab === "brigades" && (
        <div className="management-filters">
          <label className="filter-search">
            Поиск
            <input
              value={brigadeFilters.query}
              onChange={(e) =>
                setBrigadeFilters((v) => ({ ...v, query: e.target.value }))
              }
              placeholder="Название, ID или описание"
            />
          </label>
          <label>
            Специализация
            <input
              value={brigadeFilters.specialization}
              onChange={(e) =>
                setBrigadeFilters((v) => ({
                  ...v,
                  specialization: e.target.value,
                }))
              }
              placeholder="Например, освещение"
            />
          </label>
          <label>
            Департамент
            <select
              value={scopeDepartment || brigadeFilters.department_id}
              disabled={Boolean(scopeDepartment)}
              onChange={(e) =>
                setBrigadeFilters((v) => ({
                  ...v,
                  department_id: e.target.value,
                }))
              }
            >
              <option value="">Все</option>
              {departments.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Статус
            <select
              value={brigadeFilters.status}
              onChange={(e) =>
                setBrigadeFilters((v) => ({ ...v, status: e.target.value }))
              }
            >
              <option value="">Все</option>
              <option value="available">Свободна</option>
              <option value="busy">Занята</option>
              <option value="on_route">В пути</option>
              <option value="on_site">На месте</option>
              <option value="offline">Не на линии</option>
              <option value="inactive">Неактивна</option>
              <option value="archived">В архиве</option>
            </select>
          </label>
          <label>
            Сортировка
            <select
              value={`${brigadeFilters.sort_by}:${brigadeFilters.sort_order}`}
              onChange={(e) => {
                const [sort_by, sort_order] = e.target.value.split(":");
                setBrigadeFilters((v) => ({ ...v, sort_by, sort_order }));
              }}
            >
              <option value="name:asc">Название А–Я</option>
              <option value="name:desc">Название Я–А</option>
              <option value="status:asc">По статусу</option>
              <option value="created_at:desc">Сначала новые</option>
            </select>
          </label>
          <button
            onClick={() =>
              setBrigadeFilters({
                query: "",
                department_id: "",
                status: "",
                specialization: "",
                sort_by: "name",
                sort_order: "asc",
              })
            }
          >
            Сбросить
          </button>
        </div>
      )}
      {tab === "departments" && (
        <div className="management-filters">
          <label className="filter-search">
            Поиск
            <input
              value={departmentFilters.query}
              onChange={(e) =>
                setDepartmentFilters((v) => ({ ...v, query: e.target.value }))
              }
              placeholder="Название, ID или описание"
            />
          </label>
          <label>
            Статус
            <select
              value={departmentFilters.status}
              onChange={(e) =>
                setDepartmentFilters((v) => ({ ...v, status: e.target.value }))
              }
            >
              <option value="">Все</option>
              <option value="active">Активен</option>
              <option value="inactive">Неактивен</option>
              <option value="archived">В архиве</option>
            </select>
          </label>
          <label>
            Сортировка
            <select
              value={`${departmentFilters.sort_by}:${departmentFilters.sort_order}`}
              onChange={(e) => {
                const [sort_by, sort_order] = e.target.value.split(":");
                setDepartmentFilters((v) => ({ ...v, sort_by, sort_order }));
              }}
            >
              <option value="name:asc">Название А–Я</option>
              <option value="name:desc">Название Я–А</option>
              <option value="status:asc">По статусу</option>
              <option value="created_at:desc">Сначала новые</option>
            </select>
          </label>
          <button
            onClick={() =>
              setDepartmentFilters({
                query: "",
                status: "",
                sort_by: "name",
                sort_order: "asc",
              })
            }
          >
            Сбросить
          </button>
        </div>
      )}
      {tab === "people" && (
        <div className={`management-content ${person ? "with-detail" : ""}`}>
          <div className="people-table">
            <div className="people-head">
              <span>Сотрудник</span>
              <span>График</span>
              <span>Подразделение</span>
              <span>Статус</span>
            </div>
            {visiblePeople.map((p) => (
              <button
                key={p.id}
                className={person?.id === p.id ? "selected" : ""}
                onClick={() => setPerson(p)}
              >
                <div className="person-name">
                  <i>
                    {p.full_name
                      .split(" ")
                      .map((x) => x[0])
                      .join("")
                      .slice(0, 2)}
                  </i>
                  <span>
                    <b>{p.full_name}</b>
                    <small>
                      {p.position === "dispatcher" ? "Диспетчер" : "Рабочий"} ·{" "}
                      {p.email}
                    </small>
                  </span>
                </div>
                <span>
                  {p.schedule_days}, {p.schedule_start}–{p.schedule_end}
                </span>
                <span>
                  {departments.find((x) => x.id === p.department_id)?.name}
                </span>
                <em className={`person-status ${p.status.toLowerCase()}`}>
                  {p.status}
                </em>
              </button>
            ))}
          </div>
          {person && (
            <div className="person-detail">
              <button
                className="detail-close"
                onClick={() => setPerson(undefined)}
              >
                ×
              </button>
              <span className="eyebrow">Карточка сотрудника</span>
              <h2>{person.full_name}</h2>
              <p>{person.email}</p>
              <dl>
                <div>
                  <dt>Должность</dt>
                  <dd>
                    {person.position === "dispatcher" ? "Диспетчер" : "Рабочий"}
                  </dd>
                </div>
                <div>
                  <dt>Департамент</dt>
                  <dd>
                    {
                      departments.find((x) => x.id === person.department_id)
                        ?.name
                    }
                  </dd>
                </div>
                <div>
                  <dt>Бригада</dt>
                  <dd>
                    {brigades.find((x) => x.id === person.brigade_id)?.name ||
                      "Не назначена"}
                  </dd>
                </div>
                <div>
                  <dt>График</dt>
                  <dd>
                    {person.schedule_days}, {person.schedule_start}–
                    {person.schedule_end}
                  </dd>
                </div>
              </dl>
              <div className="detail-actions">
                <button className="primary" onClick={() => editPerson(person)}>
                  Изменить
                </button>
                <button
                  className={
                    person.status === "SUSPENDED" ? "primary" : "danger-action"
                  }
                  onClick={() => toggle(person)}
                >
                  {person.status === "SUSPENDED"
                    ? "Восстановить"
                    : "Приостановить"}
                </button>
              </div>
            </div>
          )}
        </div>
      )}
      {tab === "brigades" && (
        <div className="manage-card-grid">
          {visibleBrigades.map((b) => {
            const members = people.filter((x) => x.brigade_id === b.id),
              lead = members.find((x) => x.member_role === "lead");
            return (
              <article key={b.id}>
                <span className={`manage-state ${b.status.toLowerCase()}`}>
                  ● {b.status}
                </span>
                <h3>{b.name}</h3>
                <p>{b.specialization}</p>
                <dl>
                  <div>
                    <dt>Департамент</dt>
                    <dd>
                      {departments.find((x) => x.id === b.department_id)?.name}
                    </dd>
                  </div>
                  <div>
                    <dt>Сотрудников</dt>
                    <dd>{members.length}</dd>
                  </div>
                  <div>
                    <dt>Руководитель</dt>
                    <dd>{lead?.full_name || "Не назначен"}</dd>
                  </div>
                </dl>
                <label className="brigade-control">
                  Статус
                  <select
                    value={b.status}
                    onChange={(e) => changeBrigadeStatus(b, e.target.value)}
                  >
                    <option value="ACTIVE">Активна</option>
                    <option value="AVAILABLE">Свободна</option>
                    <option value="BUSY">Занята</option>
                    <option value="ON_ROUTE">В пути</option>
                    <option value="ON_SITE">На месте</option>
                    <option value="OFFLINE">Не на линии</option>
                    <option value="INACTIVE">Неактивна</option>
                    <option value="ARCHIVED">В архиве</option>
                  </select>
                </label>
                <label className="brigade-control">
                  Руководитель
                  <select
                    value={lead?.id || ""}
                    onChange={(e) => changeLead(b, e.target.value)}
                  >
                    <option value="">Не назначен</option>
                    {members.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.full_name}
                      </option>
                    ))}
                  </select>
                </label>
                <div>
                  <button onClick={() => editBrigade(b, "brigade")}>
                    Изменить
                  </button>
                  <button onClick={() => editBrigade(b, "members")}>
                    Состав
                  </button>
                  <button
                    className="danger-action"
                    onClick={() => void retireBrigade(b)}
                  >
                    Деактивировать
                  </button>
                  {role === "admin" && (
                    <button
                      className="danger-action"
                      onClick={() => void retireBrigade(b, true)}
                    >
                      Архив
                    </button>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}
      {tab === "departments" && (
        <div className="manage-card-grid">
          {visibleDepartments.map((d) => (
            <article key={d.id}>
              <span className="manage-state active">● {d.status}</span>
              <h3>{d.name}</h3>
              <p>{d.description}</p>
              <dl>
                <div>
                  <dt>Бригад</dt>
                  <dd>
                    {brigades.filter((x) => x.department_id === d.id).length}
                  </dd>
                </div>
                <div>
                  <dt>Сотрудников</dt>
                  <dd>
                    {people.filter((x) => x.department_id === d.id).length}
                  </dd>
                </div>
              </dl>
              <div>
                <button onClick={() => editDepartment(d)}>
                  Изменить департамент
                </button>
                <button
                  className="danger-action"
                  onClick={() => void deleteDepartment(d)}
                >
                  Удалить
                </button>
              </div>
            </article>
          ))}
        </div>
      )}
      {tab === "integrations" && role === "admin" && (
        <IntegrationManagement
          session={session}
          departments={departments}
          onNotice={onNotice}
        />
      )}
      {modal && (
        <div
          className="management-modal"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) setModal(null);
          }}
        >
          <form
            role="dialog"
            aria-modal="true"
            aria-label="Форма управления"
            onSubmit={
              modal.includes("department")
                ? saveDepartment
                : modal.includes("brigade")
                  ? saveBrigade
                  : modal === "members"
                    ? saveMembers
                    : savePerson
            }
          >
            <button
              type="button"
              className="modal-close"
              onClick={() => setModal(null)}
            >
              ×
            </button>
            <span className="eyebrow">Управление</span>
            <h2>
              {modal === "members"
                ? `Состав: ${brigade?.name}`
                : modal.startsWith("new-")
                  ? "Создать запись"
                  : "Изменить данные"}
            </h2>
            {modal.includes("department") ? (
              <>
                <label>
                  Название
                  <input
                    name="name"
                    required
                    defaultValue={
                      modal === "department" ? department?.name : ""
                    }
                  />
                </label>
                <label>
                  Описание
                  <textarea
                    name="description"
                    rows={3}
                    defaultValue={
                      modal === "department" ? department?.description : ""
                    }
                  />
                </label>
                {modal === "department" && (
                  <label>
                    Статус
                    <select name="status" defaultValue={department?.status?.toUpperCase()}>
                      <option value="ACTIVE">Активен</option>
                      <option value="INACTIVE">Неактивен</option>
                      {department?.status?.toUpperCase() === "ARCHIVED" && <option value="ARCHIVED">В архиве</option>}
                    </select>
                  </label>
                )}
              </>
            ) : modal.includes("brigade") ? (
              <>
                <label>
                  Название
                  <input
                    name="name"
                    required
                    defaultValue={modal === "brigade" ? brigade?.name : ""}
                  />
                </label>
                <label>
                  Департамент
                  <select
                    name="department_id"
                    required
                    defaultValue={
                      modal === "brigade"
                        ? brigade?.department_id
                        : departments[0]?.id
                    }
                  >
                    {departments.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Специализация
                  <input
                    name="specialization"
                    required
                    defaultValue={
                      modal === "brigade" ? brigade?.specialization : ""
                    }
                  />
                </label>
                <label>
                  Описание
                  <textarea
                    name="description"
                    rows={3}
                    defaultValue={
                      modal === "brigade" ? brigade?.description : ""
                    }
                  />
                </label>
              </>
            ) : modal === "members" ? (
              <div className="members-list">
                {people
                  .filter(
                    (p) =>
                      p.position === "worker" &&
                      p.department_id === brigade?.department_id,
                  )
                  .map((p) => (
                    <label key={p.id}>
                      <input
                        type="checkbox"
                        name="members"
                        value={p.id}
                        defaultChecked={p.brigade_id === brigade?.id}
                      />
                      <span>
                        <b>{p.full_name}</b>
                        <small>
                          {p.schedule_days}, {p.schedule_start}–{p.schedule_end}
                        </small>
                      </span>
                    </label>
                  ))}
              </div>
            ) : (
              <>
                <label>
                  ФИО
                  <input
                    name="full_name"
                    required
                    defaultValue={modal === "person" ? person?.full_name : ""}
                  />
                </label>
                <label>
                  Email
                  <input
                    name="email"
                    type="email"
                    required
                    defaultValue={modal === "person" ? person?.email : ""}
                  />
                </label>
                {modal === "new-person" && (
                  <label>
                    Временный пароль
                    <input
                      name="password"
                      type="password"
                      minLength={8}
                      defaultValue="ChangeMe123!"
                      required
                    />
                  </label>
                )}
                <label>
                  Тип
                  <select
                    name="position"
                    defaultValue={person?.position || "worker"}
                  >
                    <option value="worker">Рабочий</option>
                    {role === "admin" && (
                      <option value="dispatcher">Диспетчер</option>
                    )}
                  </select>
                </label>
                <label>
                  Департамент
                  <select
                    name="department_id"
                    defaultValue={person?.department_id || departments[0]?.id}
                  >
                    {departments.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  Бригада
                  <select
                    name="brigade_id"
                    defaultValue={person?.brigade_id || ""}
                  >
                    <option value="">Без бригады</option>
                    {brigades.map((b) => (
                      <option key={b.id} value={b.id}>
                        {b.name}
                      </option>
                    ))}
                  </select>
                </label>
                {scheduleFields(modal === "person" ? person : undefined)}
              </>
            )}
            <button className="primary" type="submit">
              Сохранить
            </button>
          </form>
        </div>
      )}
    </section>
  );
}
