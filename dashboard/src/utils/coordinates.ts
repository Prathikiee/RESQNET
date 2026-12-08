import type { AlertLocationDetails } from "../types/dashboard";

export interface ValidGpsLocation {
  status: "LOCATION_AVAILABLE";
  latitude: number;
  longitude: number;
  accuracyMeters?: number;
  timestamp?: string;
}

/**
 * Validates that location details contain finite numeric latitude [-90, 90]
 * and longitude [-180, 180] with LOCATION_AVAILABLE status.
 */
export function hasValidGpsCoordinates(
  locationDetails: AlertLocationDetails | null | undefined,
): locationDetails is ValidGpsLocation {
  if (!locationDetails || locationDetails.status !== "LOCATION_AVAILABLE") {
    return false;
  }
  const { latitude, longitude } = locationDetails;
  if (typeof latitude !== "number" || typeof longitude !== "number") {
    return false;
  }
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude)) {
    return false;
  }
  return (
    latitude >= -90 &&
    latitude <= 90 &&
    longitude >= -180 &&
    longitude <= 180
  );
}

/** Formats verified coordinates as `latitude, longitude` for clipboard actions. */
export function formatCoordinatePair(location: ValidGpsLocation): string {
  const lat = Number(location.latitude.toFixed(6));
  const lon = Number(location.longitude.toFixed(6));
  return `${lat}, ${lon}`;
}

/** Builds an OpenStreetMap URL only when verified coordinates pass validation. */
export function buildOpenStreetMapUrl(
  locationDetails: AlertLocationDetails | null | undefined,
): string | null {
  if (!hasValidGpsCoordinates(locationDetails)) {
    return null;
  }
  const { latitude, longitude } = locationDetails;
  return `https://www.openstreetmap.org/?mlat=${latitude}&mlon=${longitude}#map=16/${latitude}/${longitude}`;
}
