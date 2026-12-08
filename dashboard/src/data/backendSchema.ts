import type {
  AlertLocationDetails,
  AlertPriority,
  AlertVerificationStatus,
  DashboardData,
  DashboardDataSource,
  DeliveryState,
  DispatcherAckResult,
  DtnQueueTelemetry,
  GatewayStatus,
  GatewayTrustSummary,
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
  const incidentId = readOptionalNonBlankString(raw.incidentId ?? raw.incident_id);
  const senderDeviceId = readOptionalNonBlankString(
    raw.senderDeviceId ??
      raw.sender_device_id ??
      raw.senderId ??
      raw.sender_id ??
      raw.deviceId ??
      raw.device_id,
  );
  const acknowledgedAt = readOptionalNonBlankString(raw.acknowledgedAt ?? raw.acknowledged_at);
  const acknowledgedBy = readOptionalNonBlankString(raw.acknowledgedBy ?? raw.acknowledged_by);
  const acknowledgementNote = readOptionalNonBlankString(raw.acknowledgementNote ?? raw.acknowledgement_note);
  return {
    id,
    ...(incidentId ? { incidentId } : {}),
    ...(senderDeviceId ? { senderDeviceId } : {}),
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
    ...(acknowledgedAt ? { acknowledgedAt } : {}),
    ...(acknowledgedBy ? { acknowledgedBy } : {}),
    ...(acknowledgementNote ? { acknowledgementNote } : {}),
  };
}

function readOptionalNonBlankString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : undefined;
}

function readNonNegativeInt(value: unknown): number | undefined {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : undefined;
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
  const nodeType = readOptionalNonBlankString(raw.nodeType ?? raw.node_type);
  const transport = readOptionalNonBlankString(raw.transport);
  const rssiDbm = typeof raw.rssiDbm === "number" && Number.isFinite(raw.rssiDbm) ? raw.rssiDbm : undefined;
  const lastSeen = readOptionalNonBlankString(raw.lastSeen ?? raw.last_seen);
  return {
    id,
    name,
    status: status as NetworkNode["status"],
    ...(nodeType ? { nodeType } : {}),
    ...(transport ? { transport } : {}),
    ...(rssiDbm !== undefined ? { rssiDbm } : {}),
    ...(lastSeen ? { lastSeen } : {}),
  };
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
  const eventType = readOptionalNonBlankString(raw.eventType ?? raw.event_type);
  const severity = readOptionalNonBlankString(raw.severity);
  const messageId = readOptionalNonBlankString(raw.messageId ?? raw.message_id);
  const reasonCode = readOptionalNonBlankString(raw.reasonCode ?? raw.reason_code);
  const deliveryState = readOptionalEnum(
    raw.deliveryState ?? raw.delivery_state,
    VALID_DELIVERY_STATES,
    "delivery_state",
  );
  return {
    id: readRequiredNonBlankString(raw, "id"),
    description: readRequiredNonBlankString(raw, "description"),
    time: readRequiredNonBlankString(raw, "time"),
    ...(eventType ? { eventType } : {}),
    ...(severity ? { severity } : {}),
    ...(messageId ? { messageId } : {}),
    ...(reasonCode ? { reasonCode } : {}),
    ...(deliveryState ? { deliveryState } : {}),
  };
}

function parseDtnTelemetry(raw: unknown): DtnQueueTelemetry | undefined {
  if (raw === undefined || raw === null || !isRecord(raw)) {
    return undefined;
  }
  const totalEnvelopes = readNonNegativeInt(raw.totalEnvelopes ?? raw.total_envelopes);
  const queuedOffline = readNonNegativeInt(raw.queuedOffline ?? raw.queued_offline);
  const transmitting = readNonNegativeInt(raw.transmitting);
  const forwardedToPeer = readNonNegativeInt(raw.forwardedToPeer ?? raw.forwarded_to_peer);
  const deliveredToGateway = readNonNegativeInt(raw.deliveredToGateway ?? raw.delivered_to_gateway);
  const expired = readNonNegativeInt(raw.expired);
  const failed = readNonNegativeInt(raw.failed);
  if (
    totalEnvelopes === undefined ||
    queuedOffline === undefined ||
    transmitting === undefined ||
    forwardedToPeer === undefined ||
    deliveredToGateway === undefined ||
    expired === undefined ||
    failed === undefined
  ) {
    return undefined;
  }
  return {
    totalEnvelopes,
    queuedOffline,
    transmitting,
    forwardedToPeer,
    deliveredToGateway,
    expired,
    failed,
  };
}

function parseTrustSummary(raw: unknown): GatewayTrustSummary | undefined {
  if (raw === undefined || raw === null || !isRecord(raw)) {
    return undefined;
  }
  const mode = readOptionalNonBlankString(raw.mode);
  if (!mode || typeof raw.localGatewayDecryptionReady !== "boolean") {
    return undefined;
  }
  const activeRecipientKeyId = readOptionalNonBlankString(
    raw.activeRecipientKeyId ?? raw.active_recipient_key_id,
  );
  return {
    mode,
    ...(activeRecipientKeyId ? { activeRecipientKeyId } : {}),
    localGatewayDecryptionReady: raw.localGatewayDecryptionReady,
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
  const pendingUploadCount = readNonNegativeInt(
    payload.pendingUploadCount ?? payload.pending_upload_count,
  );
  const dtnTelemetry = parseDtnTelemetry(payload.dtnTelemetry ?? payload.dtn_telemetry);
  const trustSummary = parseTrustSummary(payload.trustSummary ?? payload.trust_summary);

  return {
    source: "backend",
    alerts: deduplicateAlerts(payload.alerts.map(parseAlert)),
    networkNodes: payload.networkNodes.map(parseNetworkNode),
    gatewayStatus: parseGatewayStatus(payload.gatewayStatus),
    securityFeedStatus: securityFeedStatus as SecurityFeedStatus,
    securityEvents: payload.securityEvents.map(parseSecurityEvent),
    ...(serverTime ? { serverTime } : {}),
    ...(pendingUploadCount !== undefined ? { pendingUploadCount } : {}),
    ...(dtnTelemetry ? { dtnTelemetry } : {}),
    ...(trustSummary ? { trustSummary } : {}),
  };
}

function formatContractLocation(locationRaw: unknown): {
  display: string;
  details?: AlertLocationDetails;
} {
  const details = parseLocationDetails(locationRaw);
  if (!details || details.status === "LOCATION_UNAVAILABLE" || details.latitude === undefined || details.longitude === undefined) {
    return { display: "Location unavailable", ...(details ? { details } : {}) };
  }
  const coords = `${details.latitude.toFixed(4)}, ${details.longitude.toFixed(4)}`;
  const display =
    details.accuracyMeters !== undefined
      ? `${coords} (±${Math.max(1, Math.trunc(details.accuracyMeters))}m)`
      : coords;
  return { display, details };
}

export function parseSplitContractOverview(
  incidentsPayload: unknown,
  gatewayStatusPayload: unknown,
  securityEventsPayload: unknown,
): DashboardData {
  if (!isRecord(incidentsPayload) || !Array.isArray(incidentsPayload.items)) {
    throw new Error('Contract incidents response missing "items" array.');
  }
  if (!isRecord(gatewayStatusPayload) || !Array.isArray(gatewayStatusPayload.items)) {
    throw new Error('Contract gateway status response missing "items" array.');
  }
  if (!isRecord(securityEventsPayload) || !Array.isArray(securityEventsPayload.items)) {
    throw new Error('Contract security events response missing "items" array.');
  }

  const alerts: SosAlert[] = deduplicateAlerts(
    incidentsPayload.items.map((item) => {
      if (!isRecord(item)) {
        throw new Error("Contract incident item must be an object.");
      }
      const id = readRequiredNonBlankString(item, "message_id");
      const type = readRequiredNonBlankString(item, "category");
      const loc = formatContractLocation(item.location);
      return parseAlert({
        id,
        incidentId: item.incident_id,
        senderDeviceId:
          item.senderDeviceId ??
          item.sender_device_id ??
          item.senderId ??
          item.sender_id ??
          item.deviceId ??
          item.device_id,
        type,
        description: item.description,
        location: loc.display,
        locationDetails: loc.details,
        time: readRequiredNonBlankString(item, "received_at"),
        priority: item.priority,
        deliveryState: item.delivery_state,
        security: item.security,
        acknowledgedAt: item.acknowledged_at,
        acknowledgedBy: item.acknowledged_by,
        acknowledgementNote: item.acknowledgement_note,
      });
    }),
  );

  const gwItem = gatewayStatusPayload.items[0];
  let gatewayStatus: GatewayStatus | null = null;
  let pendingUploadCount: number | undefined;
  let dtnTelemetry: DtnQueueTelemetry | undefined;
  let trustMode: string | undefined;
  const networkNodes: NetworkNode[] = [];
  if (isRecord(gwItem)) {
    const gwId = readRequiredNonBlankString(gwItem, "gateway_id");
    const rawConn = readOptionalNonBlankString(gwItem.connection_state) ?? "UNKNOWN";
    const connectionState: GatewayStatus["connectionState"] =
      rawConn === "ONLINE"
        ? "Connected"
        : rawConn === "OFFLINE"
          ? "Not connected"
          : "Unknown";
    pendingUploadCount = readNonNegativeInt(gwItem.pending_upload_count);
    dtnTelemetry = parseDtnTelemetry(gwItem.dtn_queue);
    trustMode = readOptionalNonBlankString(gwItem.trust_mode);
    gatewayStatus = {
      connectionState,
      detail: `Gateway ${gwId} (${rawConn})${pendingUploadCount !== undefined ? ` · Pending ${pendingUploadCount}` : ""}`,
    };
    networkNodes.push({
      id: gwId,
      name: `Gateway Node (${gwId})`,
      status: rawConn === "ONLINE" ? "Online" : rawConn === "OFFLINE" ? "Offline" : "Unknown",
      nodeType: "GATEWAY",
      transport: "HTTP",
    });
  }

  const securityEvents: SecurityEvent[] = securityEventsPayload.items.map((item) => {
    if (!isRecord(item)) {
      throw new Error("Contract security event item must be an object.");
    }
    return parseSecurityEvent({
      id: item.event_id,
      description: item.details ?? item.event_type,
      time: item.recorded_at ?? item.occurred_at,
      eventType: item.event_type,
      severity: item.severity,
      messageId: item.message_id,
      reasonCode: item.reason_code,
      deliveryState: item.delivery_state,
    });
  });

  const serverTime =
    readOptionalNonBlankString(incidentsPayload.server_time) ??
    readOptionalNonBlankString(gatewayStatusPayload.server_time);

  return {
    source: "backend",
    alerts,
    networkNodes,
    gatewayStatus,
    securityFeedStatus: gatewayStatus?.connectionState === "Connected" ? "connected" : "unknown",
    securityEvents,
    ...(serverTime ? { serverTime } : {}),
    ...(pendingUploadCount !== undefined ? { pendingUploadCount } : {}),
    ...(dtnTelemetry ? { dtnTelemetry } : {}),
    ...(trustMode ? { trustSummary: { mode: trustMode, localGatewayDecryptionReady: true } } : {}),
  };
}

function validateBaseHttpUrl(baseUrl: string): URL {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(DEFAULT_DASHBOARD_PATH, baseUrl);
  } catch {
    throw new Error("Configured RESQNET API base URL is invalid.");
  }
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error("RESQNET API base URL must use http or https.");
  }
  if (parsedUrl.username || parsedUrl.password) {
    throw new Error("RESQNET API URL must not embed credentials.");
  }
  return parsedUrl;
}

const GATEWAY_URL_STORAGE_KEY = "resqnet.gateway_url";
const DEFAULT_POLL_MS = 5_000;

export function normalizeValidatedGatewayUrl(rawUrl: string | null | undefined): string | null {
  const trimmed = rawUrl?.trim();
  if (!trimmed) return null;
  validateBaseHttpUrl(trimmed);
  return trimmed.replace(/\/+$/, "");
}

export function readStoredGatewayUrl(): string | null {
  if (typeof window === "undefined") {
    return null;
  }
  try {
    const raw = window.localStorage?.getItem(GATEWAY_URL_STORAGE_KEY);
    return normalizeValidatedGatewayUrl(raw);
  } catch {
    return null;
  }
}

export function writeStoredGatewayUrl(url: string | null): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    if (url === null) {
      window.localStorage?.removeItem(GATEWAY_URL_STORAGE_KEY);
    } else {
      window.localStorage?.setItem(GATEWAY_URL_STORAGE_KEY, url);
    }
  } catch {
    // Ignore restricted storage environments cleanly without blocking in-memory URL connection.
  }
}

export function readConfiguredEnvApiBaseUrl(): string | null {
  const raw = import.meta.env.VITE_RESQNET_API_BASE_URL;
  if (typeof raw !== "string" || raw.trim().length === 0) {
    return null;
  }
  return raw.trim();
}

export function readConfiguredPollIntervalMs(
  rawInterval: string | undefined = import.meta.env.VITE_RESQNET_POLL_INTERVAL_MS,
): number {
  if (!rawInterval) return DEFAULT_POLL_MS;
  const parsed = Number.parseInt(rawInterval.trim(), 10);
  if (!Number.isFinite(parsed)) return DEFAULT_POLL_MS;
  return Math.min(60_000, Math.max(1_000, parsed));
}

export function createHttpDashboardDataSource(
  baseUrl: string,
  fetchImpl: typeof fetch = fetch,
  endpointPath: string = DEFAULT_DASHBOARD_PATH,
): DashboardDataSource {
  validateBaseHttpUrl(baseUrl);
  const parsedUrl = new URL(endpointPath, baseUrl);

  return {
    async getDashboardData(): Promise<DashboardData> {
      const response = await fetchImpl(parsedUrl.toString(), {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
      });
      if (response.status === 404 && endpointPath === DEFAULT_DASHBOARD_PATH) {
        const [incRes, gwRes, secRes] = await Promise.all([
          fetchImpl(new URL("/api/v1/incidents", baseUrl).toString(), {
            method: "GET",
            headers: { Accept: "application/json" },
            signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
          }),
          fetchImpl(new URL("/api/v1/gateways/status", baseUrl).toString(), {
            method: "GET",
            headers: { Accept: "application/json" },
            signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
          }),
          fetchImpl(new URL("/api/v1/security-events", baseUrl).toString(), {
            method: "GET",
            headers: { Accept: "application/json" },
            signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
          }),
        ]);
        if (!incRes.ok || !gwRes.ok || !secRes.ok) {
          throw new Error(
            `Dashboard contract fallback failed (HTTP ${incRes.status}/${gwRes.status}/${secRes.status}).`,
          );
        }
        return parseSplitContractOverview(
          await incRes.json(),
          await gwRes.json(),
          await secRes.json(),
        );
      }
      if (!response.ok) {
        throw new Error(`Dashboard backend request failed with HTTP ${response.status}.`);
      }
      const rawJson: unknown = await response.json();
      return parseBackendDashboardPayload(rawJson);
    },

    async acknowledgeAlert(messageId: string, note?: string): Promise<DispatcherAckResult> {
      const cleanId = messageId.trim();
      if (!cleanId) {
        throw new Error("Incident message ID is required to acknowledge.");
      }
      const ackUrl = new URL(
        `/api/v1/incidents/${encodeURIComponent(cleanId)}/acknowledge`,
        baseUrl,
      );
      const response = await fetchImpl(ackUrl.toString(), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          dispatcher_id: "command-dispatcher",
          ...(note && note.trim().length > 0 ? { note: note.trim() } : {}),
        }),
        signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
      });
      if (!response.ok) {
        throw new Error(`Failed to acknowledge SOS ${cleanId} (HTTP ${response.status}).`);
      }
      const json: unknown = await response.json();
      if (!isRecord(json)) {
        throw new Error("Invalid acknowledgement response from Gateway.");
      }
      return {
        messageId: readRequiredNonBlankString(json, "message_id"),
        incidentId: readRequiredNonBlankString(json, "incident_id"),
        acknowledgementId: readRequiredNonBlankString(json, "acknowledgement_id"),
        acknowledgedAt: readRequiredNonBlankString(json, "acknowledged_at"),
        acknowledgedBy: readRequiredNonBlankString(json, "acknowledged_by"),
        ...(readOptionalNonBlankString(json.note) ? { note: readOptionalNonBlankString(json.note) } : {}),
        ...(typeof json.duplicate === "boolean" ? { duplicate: json.duplicate } : {}),
      };
    },
  };
}
