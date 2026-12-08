import type { Position } from "./types";

export const operationalStatuses = new Set([
  "ACTIVE",
  "AVAILABLE",
  "BUSY",
  "ON_ROUTE",
  "ON_SITE",
]);

const vehicleFreshnessSeconds = 120;

export function hasFreshPosition(vehicle: Position) {
  return (
    Number(vehicle.recorded_at) >= Date.now() / 1000 - vehicleFreshnessSeconds
  );
}
