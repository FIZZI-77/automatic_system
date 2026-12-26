export type ZonePoint = [number, number];
export type BrigadeZoneRecord = {
  id: string;
  brigade_id: string;
  name: string;
  priority: number;
  points: ZonePoint[];
};
