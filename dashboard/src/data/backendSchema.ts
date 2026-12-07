import type {
  AlertLocationDetails,
  AlertPriority,
  AlertVerificationStatus,
  DashboardData,
  DashboardDataSource,
  DeliveryState,
  GatewayStatus,
  IncidentSecurityMetadata,
  NetworkNode,
  PayloadState,
  ReplayState,
  SecurityEvent,
  SecurityFeedStatus,
  SenderAuthorizationState,
  SignatureState,
  SosAlert,
} from "../types/dashboard";

const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
const DEFAULT_DASHBOARD_PATH = "/api/v1/dashboard";

const VALID_PRIORITIES = new Set<AlertPriority>(["Critical", "High", "Medium"]);
const VALID_NODE_STATUSES = new Set<NetworkNode["status"]>([
  "Online",
  "Offline",
  "Unknown",
]);
const VALID_GATEWAY_STATES = new Set<GatewayStatus["connectionState"]>([
  "Connected",
  "Not connected",
  "Unknown",
]);
const VALID_FEED_STATUSES = new Set<SecurityFeedStatus>([
  "connected",
  "not-connected",
  "unknown",
]);
const VALID_DELIVERY_STATES = new Set<DeliveryState>([
  "READY",
  "PREPARING_SOS",
  "QUEUED_OFFLINE",
  "TRANSMITTING",
  "FORWARDED_TO_PEER",
  "RECEIVED_BY_GATEWAY",
  "DELIVERED_TO_DASHBOARD",
  "EXPIRED",
  "REJECTED_OR_FAILED",
]);
const VALID_SIG_STATES = new Set<SignatureState>([
  "UNVERIFIED",
  "SIGNATURE_VERIFIED",
  "SIGNATURE_INVALID",
]);
const VALID_AUTH_STATES = new Set<SenderAuthorizationState>([
  "UNKNOWN",
  "SENDER_AUTHORIZED",
  "UNAUTHORIZED_SENDER",
]);
const VALID_PAYLOAD_STATES = new Set<PayloadState>([
  "NOT_DECRYPTED",
  "DECRYPTED_SUCCESS",
  "DECRYPTION_FAILED",
]);
const VALID_REPLAY_STATES = new Set<ReplayState>([
  "NOT_CHECKED",
  "CLEAR",
  "REPLAY_DETECTED",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readRequiredNonBlankString(
  record: Record<string, unknown>,
  field: string,
): string {
  const value = record[field];
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`Dashboard payload field "${field}" must be a non-empty string.`);
  }
  return value.trim();
}

function readOptionalEnum<T extends string>(
  value: unknown,
  allowed: Set<T>,
  field: string,
): T | undefined {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value !== "string" || !allowed.has(value as T)) {
    throw new Error(`Dashboard payload field "${field}" has invalid value.`);
  }
  return value as T;
}

function parseSecurityMetadata(raw: unknown): IncidentSecurityMetadata | undefined {
  if (raw === undefined || raw === null) {
    return undefined;
  }
  if (!isRecord(raw)) {
    throw new Error('Dashboard alert field "security" must be an object.');
  }
  const signatureState = readOptionalEnum(
    raw.signatureState ?? raw.signature_state,
    VALID_SIG_STATES,
    "signature_state",
  );
  const senderAuthorizationState = readOptionalEnum(
    raw.senderAuthorizationState ?? raw.sender_authorization_state,
    VALID_AUTH_STATES,
    "sender_authorization_state",
  );
  const payloadState = readOptionalEnum(
    raw.payloadState ?? raw.payload_state,
    VALID_PAYLOAD_STATES,
    "payload_state",
  );
  const replayState = readOptionalEnum(
    raw.replayState ?? raw.replay_state,
    VALID_REPLAY_STATES,
    "replay_state",
  );
  const verifiedAtRaw = raw.verifiedAt ?? raw.verified_at;
  if (
    verifiedAtRaw !== undefined &&
    verifiedAtRaw !== null &&
    (typeof verifiedAtRaw !== "string" || verifiedAtRaw.trim().length === 0)
  ) {
    throw new Error('Dashboard alert field "verified_at" must be a non-empty string.');
  }
  return {
    signatureState,
    senderAuthorizationState,
    payloadState,
    replayState,
    verifiedAt: typeof verifiedAtRaw === "string" ? verifiedAtRaw.trim() : undefined,
  };
}

function resolveVerificationStatus(
  rawStatus: unknown,
  securityMetadata: IncidentSecurityMetadata | undefined,
): AlertVerificationStatus | undefined {
  if (securityMetadata) {
    const allVerified =
      securityMetadata.signatureState === "SIGNATURE_VERIFIED" &&
      securityMetadata.senderAuthorizationState === "SENDER_AUTHORIZED" &&
      securityMetadata.payloadState === "DECRYPTED_SUCCESS" &&
      securityMetadata.replayState === "CLEAR";
    return allVerified ? "Verified" : "Pending";
  }
  if (rawStatus === undefined || rawStatus === null) {
    return undefined;
  }
  if (rawStatus !== "Verified" && rawStatus !== "Pending") {
    throw new Error('Dashboard alert field "verificationStatus" must be "Verified" or "Pending".');
  }
  return rawStatus;
}

function parseLocationDetails(raw: unknown): AlertLocationDetails | undefined {
  if (raw === undefined || raw === null) {
    return undefined;
  }
  if (!isRecord(raw)) {
    throw new Error('Dashboard alert field "locationDetails" must be an object.');
  }
  const status = raw.status;
  if (status !== "LOCATION_AVAILABLE" && status !== "LOCATION_UNAVAILABLE") {
    throw new Error('Dashboard alert field "locationDetails.status" is invalid.');
  }
  if (status === "LOCATION_UNAVAILABLE") {
    return { status };
  }
  const latitude = raw.latitude;
  const longitude = raw.longitude;
  if (
    typeof latitude !== "number" ||
    !Number.isFinite(latitude) ||
    latitude < -90 ||
    latitude > 90 ||
    typeof longitude !== "number" ||
    !Number.isFinite(longitude) ||
    longitude < -180 ||
    longitude > 180
  ) {
    throw new Error("Dashboard alert coordinates are out of range.");
  }
  const accuracyRaw = raw.accuracyMeters ?? raw.accuracy_meters;
  if (
    accuracyRaw !== undefined &&
    accuracyRaw !== null &&
    (typeof accuracyRaw !== "number" || !Number.isFinite(accuracyRaw) || accuracyRaw < 0)
  ) {
    throw new Error('Dashboard alert field "accuracy_meters" must be a non-negative number.');
  }
  const timestampRaw = raw.timestamp;
  if (
    timestampRaw !== undefined &&
    timestampRaw !== null &&
    (typeof timestampRaw !== "string" || timestampRaw.trim().length === 0)
  ) {
    throw new Error('Dashboard alert field "locationDetails.timestamp" must be a non-empty string.');
  }
  return {
    status,
    latitude,
    longitude,
    ...(typeof accuracyRaw === "number" ? { accuracyMeters: accuracyRaw } : {}),
    ...(typeof timestampRaw === "string" ? { timestamp: timestampRaw.trim() } : {}),
  };
}

function parseAlert(raw: unknown): SosAlert {
  if (!isRecord(raw)) {
    throw new Error("Each dashboard alert entry must be an object.");
  }
  const id = readRequiredNonBlankString(raw, "id");
  const type = readRequiredNonBlankString(raw, "type");
  const location = readRequiredNonBlankString(raw, "location");
  const time = readRequiredNonBlankString(raw, "time");
  const priority = raw.priority;
  if (typeof priority !== "string" || !VALID_PRIORITIES.has(priority as AlertPriority)) {
    throw new Error(`Alert "${id}" has unsupported priority.`);
  }
  const descriptionRaw = raw.description;
  if (
    descriptionRaw !== undefined &&
    descriptionRaw !== null &&
    typeof descriptionRaw !== "string"
  ) {
    throw new Error(`Alert "${id}" has invalid description.`);
  }
  const description =
    typeof descriptionRaw === "string" && descriptionRaw.trim().length > 0
      ? descriptionRaw.trim()
      : undefined;
  const locationDetails = parseLocationDetails(raw.locationDetails ?? raw.location_details);
  const batteryRaw = raw.batteryLevelPercent ?? raw.battery_level_percent;
  const batteryLevelPercent =
    typeof batteryRaw === "number" &&
    Number.isInteger(batteryRaw) &&
    batteryRaw >= 0 &&
    batteryRaw <= 100
      ? batteryRaw
      : undefined;
  const deliveryState = readOptionalEnum(
    raw.deliveryState ?? raw.delivery_state,
    VALID_DELIVERY_STATES,
    "delivery_state",
  );
  const securityMetadata = parseSecurityMetadata(raw.securityMetadata ?? raw.security);
  const verificationStatus = resolveVerificationStatus(
    raw.verificationStatus,
    securityMetadata,
  );
  return {
    id,
    type,
    ...(description ? { description } : {}),
    location,
    ...(locationDetails ? { locationDetails } : {}),
    time,
    priority: priority as AlertPriority,
    ...(verificationStatus ? { verificationStatus } : {}),
    ...(deliveryState ? { deliveryState } : {}),
    ...(securityMetadata ? { securityMetadata } : {}),
    ...(batteryLevelPercent !== undefined ? { batteryLevelPercent } : {}),
  };
}

function deduplicateAlerts(alerts: SosAlert[]): SosAlert[] {
  const byId = new Map<string, SosAlert>();
  for (const alert of alerts) {
    const existing = byId.get(alert.id);
    if (!existing) {
      byId.set(alert.id, alert);
    } else if (
      existing.verificationStatus !== "Verified" &&
      alert.verificationStatus === "Verified"
    ) {
      byId.set(alert.id, alert);
    }
  }
  return Array.from(byId.values());
}

function parseNetworkNode(raw: unknown): NetworkNode {
  if (!isRecord(raw)) {
    throw new Error("Each network node entry must be an object.");
  }
  const id = readRequiredNonBlankString(raw, "id");
  const name = readRequiredNonBlankString(raw, "name");
  const status = raw.status;
  if (typeof status !== "string" || !VALID_NODE_STATUSES.has(status as NetworkNode["status"])) {
    throw new Error(`Network node "${id}" has invalid status.`);
  }
  return { id, name, status: status as NetworkNode["status"] };
}

function parseGatewayStatus(raw: unknown): GatewayStatus | null {
  if (raw === null || raw === undefined) {
    return null;
  }
  if (!isRecord(raw)) {
    throw new Error('Dashboard payload field "gatewayStatus" must be an object or null.');
  }
  const connectionState = raw.connectionState;
  if (
    typeof connectionState !== "string" ||
    !VALID_GATEWAY_STATES.has(connectionState as GatewayStatus["connectionState"])
  ) {
    throw new Error('Dashboard payload field "gatewayStatus.connectionState" is invalid.');
  }
  const detail = readRequiredNonBlankString(raw, "detail");
  return {
    connectionState: connectionState as GatewayStatus["connectionState"],
    detail,
  };
}

function parseSecurityEvent(raw: unknown): SecurityEvent {
  if (!isRecord(raw)) {
    throw new Error("Each security event entry must be an object.");
  }
  return {
    id: readRequiredNonBlankString(raw, "id"),
    description: readRequiredNonBlankString(raw, "description"),
    time: readRequiredNonBlankString(raw, "time"),
  };
}

/**
 * Validates untrusted backend dashboard JSON fail-closed, deduplicates incidents by stable `id`,
 * and refuses to promote unverified incidents into `Verified` state without backend security proof.
 */
export function parseBackendDashboardPayload(payload: unknown): DashboardData {
  if (!isRecord(payload)) {
    throw new Error("Backend dashboard response must be a JSON object.");
  }
  if (!Array.isArray(payload.alerts)) {
    throw new Error('Backend dashboard response missing "alerts" array.');
  }
  if (!Array.isArray(payload.networkNodes)) {
    throw new Error('Backend dashboard response missing "networkNodes" array.');
  }
  if (!Array.isArray(payload.securityEvents)) {
    throw new Error('Backend dashboard response missing "securityEvents" array.');
  }
  const securityFeedStatus = payload.securityFeedStatus;
  if (
    typeof securityFeedStatus !== "string" ||
    !VALID_FEED_STATUSES.has(securityFeedStatus as SecurityFeedStatus)
  ) {
    throw new Error('Backend dashboard response has invalid "securityFeedStatus".');
  }
  const serverTimeRaw = payload.serverTime ?? payload.server_time;
  const serverTime =
    typeof serverTimeRaw === "string" && serverTimeRaw.trim().length > 0
      ? serverTimeRaw.trim()
      : undefined;

  return {
    source: "backend",
    alerts: deduplicateAlerts(payload.alerts.map(parseAlert)),
    networkNodes: payload.networkNodes.map(parseNetworkNode),
    gatewayStatus: parseGatewayStatus(payload.gatewayStatus),
    securityFeedStatus: securityFeedStatus as SecurityFeedStatus,
    securityEvents: payload.securityEvents.map(parseSecurityEvent),
    ...(serverTime ? { serverTime } : {}),
  };
}

export function createHttpDashboardDataSource(
  baseUrl: string,
  fetchImpl: typeof fetch = fetch,
  endpointPath: string = DEFAULT_DASHBOARD_PATH,
): DashboardDataSource {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(endpointPath, baseUrl);
  } catch {
    throw new Error("Configured RESQNET API base URL is invalid.");
  }
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error("RESQNET API base URL must use http or https.");
  }
  if (parsedUrl.username || parsedUrl.password) {
    throw new Error("RESQNET API URL must not embed credentials.");
  }

  return {
    async getDashboardData(): Promise<DashboardData> {
      const response = await fetchImpl(parsedUrl.toString(), {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
      });
      if (!response.ok) {
        throw new Error(`Dashboard backend request failed with HTTP ${response.status}.`);
      }
      const rawJson: unknown = await response.json();
      return parseBackendDashboardPayload(rawJson);
    },
  };
}
