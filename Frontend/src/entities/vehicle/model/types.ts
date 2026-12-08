export type Position = {
  vehicle_id: string;
  brigade_id: string;
  latitude: number;
  longitude: number;
  speed_kmh: number;
  heading: number;
  recorded_at: number;
  department_id?: string;
};
