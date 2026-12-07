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
}

export interface NetworkNode {
  id: string;
  name: string;
  status: "Online" | "Offline" | "Unknown";
}

export interface GatewayStatus {
  connectionState: "Connected" | "Not connected" | "Unknown";
  detail: string;
}

export interface SecurityEvent {
  id: string;
  description: string;
  time: string;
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
}

export interface DashboardDataSource {
  getDashboardData(): Promise<DashboardData>;
}
