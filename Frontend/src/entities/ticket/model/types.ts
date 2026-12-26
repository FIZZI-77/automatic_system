export type Ticket = {
  id: string;
  department_id: string;
  category_id: string;
  user_id: string;
  brigade_id?: string;
  asset_id?: string;
  title: string;
  description: string;
  status: string;
  priority: string;
  address: string;
  latitude: number;
  longitude: number;
  created_at: number;
  updated_at: number;
  assigned_at?: number;
  completed_at?: number;
  canceled_at?: number;
  ticket_type?: "INCIDENT" | "REQUEST";
  dispatch_kind?: "LEGACY" | "REPORT" | "WORK_PART" | "INCIDENT_WORK" | "SUMMARY";
  /** Состояние работ отдельно от жизненного цикла обращения. */
  work_status?: string;
  incident_id?: string;
  external_system_id?: string;
  external_id?: string;
  created_by_name?: string;
  accepted_by_name?: string;
};

export type Category = { id: string; name: string; description?: string };
