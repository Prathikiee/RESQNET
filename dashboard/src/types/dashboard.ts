export type AlertPriority = "Critical" | "High" | "Medium";

export type AlertVerificationStatus = "Verified" | "Pending";

export type DeliveryState =
  | "READY"
  | "PREPARING_SOS"
  | "QUEUED_OFFLINE"
  | "TRANSMITTING"
  | "FORWARDED_TO_PEER"
  | "RECEIVED_BY_GATEWAY"
  | "DELIVERED_TO_DASHBOARD"
  | "EXPIRED"
  | "REJECTED_OR_FAILED";

export type SignatureState =
  | "UNVERIFIED"
  | "SIGNATURE_VERIFIED"
  | "SIGNATURE_INVALID";

export type SenderAuthorizationState =
  | "UNKNOWN"
  | "SENDER_AUTHORIZED"
  | "UNAUTHORIZED_SENDER";

export type PayloadState =
  | "NOT_DECRYPTED"
  | "DECRYPTED_SUCCESS"
  | "DECRYPTION_FAILED";

export type ReplayState =
  | "NOT_CHECKED"
  | "CLEAR"
  | "REPLAY_DETECTED";

export interface IncidentSecurityMetadata {
  signatureState?: SignatureState;
  senderAuthorizationState?: SenderAuthorizationState;
  payloadState?: PayloadState;
  replayState?: ReplayState;
  verifiedAt?: string;
}

export interface AlertLocationDetails {
  status: "LOCATION_AVAILABLE" | "LOCATION_UNAVAILABLE";
  latitude?: number;
  longitude?: number;
  accuracyMeters?: number;
  timestamp?: string;
}

export interface SosAlert {
  id: string;
  incidentId?: string;
  senderDeviceId?: string;
  type: string;
  description?: string;
  location: string;
  locationDetails?: AlertLocationDetails;
  time: string;
  priority: AlertPriority;
  verificationStatus?: AlertVerificationStatus;
  deliveryState?: DeliveryState;
  securityMetadata?: IncidentSecurityMetadata;
  batteryLevelPercent?: number;
  acknowledgedAt?: string;
  acknowledgedBy?: string;
  acknowledgementNote?: string;
}

export interface NetworkNode {
  id: string;
  name: string;
  status: "Online" | "Offline" | "Unknown";
  nodeType?: string;
  transport?: string;
  rssiDbm?: number;
  lastSeen?: string;
}

export interface GatewayStatus {
  connectionState: "Connected" | "Not connected" | "Unknown";
  detail: string;
}

export interface SecurityEvent {
  id: string;
  description: string;
  time: string;
  eventType?: string;
  severity?: string;
  messageId?: string;
  reasonCode?: string;
  deliveryState?: DeliveryState;
}

export interface DtnQueueTelemetry {
  totalEnvelopes: number;
  queuedOffline: number;
  transmitting: number;
  forwardedToPeer: number;
  deliveredToGateway: number;
  expired: number;
  failed: number;
}

export interface GatewayTrustSummary {
  mode: string;
  activeRecipientKeyId?: string;
  localGatewayDecryptionReady: boolean;
}

export interface DispatcherAckResult {
  messageId: string;
  incidentId: string;
  acknowledgementId: string;
  acknowledgedAt: string;
  acknowledgedBy: string;
  note?: string;
  duplicate?: boolean;
}

export type SecurityFeedStatus = "connected" | "not-connected" | "unknown";

export interface DashboardData {
  source: "demo" | "backend";
  alerts: SosAlert[];
  networkNodes: NetworkNode[];
  gatewayStatus: GatewayStatus | null;
  securityFeedStatus: SecurityFeedStatus;
  securityEvents: SecurityEvent[];
  serverTime?: string;
  pendingUploadCount?: number;
  dtnTelemetry?: DtnQueueTelemetry;
  trustSummary?: GatewayTrustSummary;
}

export interface DashboardDataSource {
  getDashboardData(): Promise<DashboardData>;
  acknowledgeAlert?(messageId: string, note?: string): Promise<DispatcherAckResult>;
}
