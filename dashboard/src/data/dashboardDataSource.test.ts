import { describe, expect, it, vi } from "vitest";
import {
  normalizeValidatedGatewayUrl,
  readConfiguredPollIntervalMs,
} from "./backendSchema";
import {
  createHttpDashboardDataSource,
  dashboardDataSource,
  parseBackendDashboardPayload,
  parseSplitContractOverview,
  resolveConfiguredDashboardDataSource,
} from "./dashboardDataSource";
import { demoDashboardData } from "./demoData";
import {
  buildOpenStreetMapUrl,
  formatCoordinatePair,
  hasValidGpsCoordinates,
} from "../utils/coordinates";

describe("dashboardDataSource", () => {
  it("returns the configured demo dashboard data when no API base URL is set", async () => {
    await expect(dashboardDataSource.getDashboardData()).resolves.toEqual(
      demoDashboardData,
    );
    await expect(
      resolveConfiguredDashboardDataSource(undefined).getDashboardData(),
    ).resolves.toEqual(demoDashboardData);
  });

  it("validates backend payloads, suppresses duplicates, and requires verified security state", () => {
    const parsed = parseBackendDashboardPayload({
      alerts: [
        {
          id: "msg-1",
          type: "Medical",
          location: "Zone A",
          time: "2026-12-06T09:00:00Z",
          priority: "Critical",
          verified: true,
          security: {
            signature_state: "UNVERIFIED",
            sender_authorization_state: "UNKNOWN",
            payload_state: "NOT_DECRYPTED",
            replay_state: "NOT_CHECKED",
          },
        },
        {
          id: "msg-1",
          type: "Medical",
          location: "Zone A",
          time: "2026-12-06T09:01:00Z",
          priority: "Critical",
          delivery_state: "DELIVERED_TO_DASHBOARD",
          security: {
            signature_state: "SIGNATURE_VERIFIED",
            sender_authorization_state: "SENDER_AUTHORIZED",
            payload_state: "DECRYPTED_SUCCESS",
            replay_state: "CLEAR",
          },
        },
      ],
      networkNodes: [{ id: "gw-1", name: "Gateway Alpha", status: "Online" }],
      gatewayStatus: { connectionState: "Connected", detail: "Healthy" },
      securityFeedStatus: "connected",
      securityEvents: [
        { id: "ev-1", description: "Verified SOS msg-1", time: "2026-12-06T09:01:00Z" },
      ],
    });

    expect(parsed.source).toBe("backend");
    expect(parsed.alerts).toHaveLength(1);
    expect(parsed.alerts[0]?.verificationStatus).toBe("Verified");
    expect(parsed.alerts[0]?.deliveryState).toBe("DELIVERED_TO_DASHBOARD");
  });

  it("refuses to mark an alert Verified when security state is incomplete even if verified=true", () => {
    const parsed = parseBackendDashboardPayload({
      alerts: [
        {
          id: "msg-2",
          type: "Fire",
          location: "Zone B",
          time: "2026-12-06T09:02:00Z",
          priority: "High",
          verified: true,
          security: {
            signature_state: "SIGNATURE_VERIFIED",
            sender_authorization_state: "UNAUTHORIZED_SENDER",
            payload_state: "DECRYPTED_SUCCESS",
            replay_state: "CLEAR",
          },
        },
      ],
      networkNodes: [],
      gatewayStatus: null,
      securityFeedStatus: "connected",
      securityEvents: [],
    });

    expect(parsed.alerts[0]?.verificationStatus).toBe("Pending");
  });

  it("rejects malformed backend payloads and HTTP errors without falling back to demo data", async () => {
    expect(() => parseBackendDashboardPayload({ alerts: [] })).toThrow();
    expect(() =>
      createHttpDashboardDataSource("https://user:pass@example.com"),
    ).toThrow();
    expect(() => createHttpDashboardDataSource("ftp://example.com")).toThrow();

    const failingFetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 503,
      json: async () => demoDashboardData,
    } as Response);

    const ds = createHttpDashboardDataSource(
      "https://api.resqnet.example",
      failingFetch,
    );
    await expect(ds.getDashboardData()).rejects.toThrow("HTTP 503");
  });

  it("parses validated locationDetails, description, batteryLevelPercent, and server_time fail-closed", () => {
    const parsed = parseBackendDashboardPayload({
      alerts: [
        {
          id: "live-1",
          type: "Medical",
          description: "Emergency near east gate",
          location: "12.9716, 77.5946 (±8m)",
          locationDetails: {
            status: "LOCATION_AVAILABLE",
            latitude: 12.9716,
            longitude: 77.5946,
            accuracy_meters: 8,
            timestamp: "2026-12-07T14:55:00Z",
          },
          time: "2026-12-07T14:55:02Z",
          priority: "Critical",
          batteryLevelPercent: 81,
          deliveryState: "DELIVERED_TO_DASHBOARD",
          securityMetadata: {
            signatureState: "SIGNATURE_VERIFIED",
            senderAuthorizationState: "SENDER_AUTHORIZED",
            payloadState: "DECRYPTED_SUCCESS",
            replayState: "CLEAR",
          },
        },
      ],
      networkNodes: [],
      gatewayStatus: { connectionState: "Connected", detail: "Online" },
      securityFeedStatus: "connected",
      securityEvents: [],
      server_time: "2026-12-07T14:55:05Z",
    });

    expect(parsed.serverTime).toBe("2026-12-07T14:55:05Z");
    expect(parsed.alerts[0]?.description).toBe("Emergency near east gate");
    expect(parsed.alerts[0]?.batteryLevelPercent).toBe(81);
    expect(parsed.alerts[0]?.locationDetails?.latitude).toBe(12.9716);
    expect(parsed.alerts[0]?.verificationStatus).toBe("Verified");

    expect(() =>
      parseBackendDashboardPayload({
        alerts: [
          {
            id: "bad-coords",
            type: "Fire",
            location: "Invalid",
            locationDetails: {
              status: "LOCATION_AVAILABLE",
              latitude: 120,
              longitude: 77,
            },
            time: "2026-12-07T14:55:02Z",
            priority: "High",
          },
        ],
        networkNodes: [],
        gatewayStatus: null,
        securityFeedStatus: "not-connected",
        securityEvents: [],
      }),
    ).toThrow("coordinates are out of range");
  });

  it("parses dtnTelemetry, trustSummary, dispatcher acknowledgement fields, and supports acknowledgeAlert POST", async () => {
    const parsed = parseBackendDashboardPayload({
      alerts: [
        {
          id: "ack-test-1",
          incidentId: "inc-ack-test-1",
          type: "Flood",
          location: "12.9716, 77.5946",
          time: "2026-12-07T18:00:00Z",
          priority: "Critical",
          deliveryState: "DELIVERED_TO_DASHBOARD",
          acknowledgedAt: "2026-12-07T18:02:00Z",
          acknowledgedBy: "ops-1",
          acknowledgementNote: "Boat team en route",
          securityMetadata: {
            signatureState: "SIGNATURE_VERIFIED",
            senderAuthorizationState: "SENDER_AUTHORIZED",
            payloadState: "DECRYPTED_SUCCESS",
            replayState: "CLEAR",
          },
        },
      ],
      networkNodes: [
        {
          id: "ble:peer-A",
          name: "BLE Peer A (-52 dBm)",
          status: "Online",
          nodeType: "DTN_PEER",
          transport: "BLE",
          rssiDbm: -52,
        },
      ],
      gatewayStatus: { connectionState: "Connected", detail: "Online" },
      securityFeedStatus: "connected",
      securityEvents: [
        {
          id: "evt-1",
          description: "Verified & decrypted SOS",
          time: "2026-12-07T18:00:01Z",
          eventType: "SIGNATURE_VERIFIED",
          severity: "INFO",
          reasonCode: "OK",
        },
      ],
      dtnTelemetry: {
        totalEnvelopes: 4,
        queuedOffline: 1,
        transmitting: 0,
        forwardedToPeer: 1,
        deliveredToGateway: 2,
        expired: 0,
        failed: 0,
      },
      trustSummary: {
        mode: "LOCAL_DEMO_GENERATED",
        activeRecipientKeyId: "demo-local-gw-key-v1",
        localGatewayDecryptionReady: true,
      },
    });

    expect(parsed.alerts[0]?.acknowledgedBy).toBe("ops-1");
    expect(parsed.alerts[0]?.acknowledgementNote).toBe("Boat team en route");
    expect(parsed.dtnTelemetry?.deliveredToGateway).toBe(2);
    expect(parsed.trustSummary?.localGatewayDecryptionReady).toBe(true);
    expect(parsed.networkNodes[0]?.rssiDbm).toBe(-52);

    const mockFetch = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        message_id: "ack-test-1",
        incident_id: "inc-ack-test-1",
        acknowledgement_id: "dack-1234",
        acknowledged_at: "2026-12-07T18:02:00Z",
        acknowledged_by: "command-dispatcher",
        duplicate: false,
      }),
    } as Response);

    const ds = createHttpDashboardDataSource("http://127.0.0.1:8080", mockFetch);
    const ack = await ds.acknowledgeAlert?.("ack-test-1", "Crew dispatched");
    expect(ack?.acknowledgementId).toBe("dack-1234");
    expect(mockFetch).toHaveBeenCalledWith(
      "http://127.0.0.1:8080/api/v1/incidents/ack-test-1/acknowledge",
      expect.objectContaining({ method: "POST" }),
    );
  });

  it("maps split Gateway contract endpoints when /api/v1/dashboard returns 404", async () => {
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith("/api/v1/dashboard")) {
        return { ok: false, status: 404 } as Response;
      }
      if (url.endsWith("/api/v1/incidents")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            items: [
              {
                incident_id: "inc-c1",
                message_id: "c1",
                received_at: "2026-12-07T18:00:00Z",
                category: "Medical",
                priority: "Critical",
                description: "Contract incident",
                location: { status: "LOCATION_UNAVAILABLE" },
                delivery_state: "DELIVERED_TO_DASHBOARD",
                security: {
                  signature_state: "SIGNATURE_VERIFIED",
                  sender_authorization_state: "SENDER_AUTHORIZED",
                  payload_state: "DECRYPTED_SUCCESS",
                  replay_state: "CLEAR",
                },
              },
            ],
            server_time: "2026-12-07T18:00:01Z",
          }),
        } as Response;
      }
      if (url.endsWith("/api/v1/gateways/status")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            items: [
              {
                gateway_id: "gw-1",
                connection_state: "ONLINE",
                pending_upload_count: 2,
              },
            ],
            server_time: "2026-12-07T18:00:01Z",
          }),
        } as Response;
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          items: [
            {
              event_id: "sec-c1",
              recorded_at: "2026-12-07T18:00:01Z",
              event_type: "SIGNATURE_VERIFIED",
              severity: "INFO",
              details: "Verified SOS c1",
            },
          ],
        }),
      } as Response;
    }) as unknown as typeof fetch;

    const ds = createHttpDashboardDataSource("http://127.0.0.1:8080", fetchMock);
    const data = await ds.getDashboardData();
    expect(data.alerts[0]?.id).toBe("c1");
    expect(data.alerts[0]?.verificationStatus).toBe("Verified");
    expect(data.gatewayStatus?.connectionState).toBe("Connected");
    expect(data.securityEvents[0]?.eventType).toBe("SIGNATURE_VERIFIED");
    expect(parseSplitContractOverview({ items: [] }, { items: [] }, { items: [] }).source).toBe("backend");
  });

  it("validates runtime URLs, clamps poll intervals, and never falls back to demo data on invalid env URL", async () => {
    expect(normalizeValidatedGatewayUrl(" http://192.168.1.24:8080/ ")).toBe("http://192.168.1.24:8080");
    expect(() => normalizeValidatedGatewayUrl("ftp://invalid.example")).toThrow();
    expect(readConfiguredPollIntervalMs(undefined)).toBe(5000);
    expect(readConfiguredPollIntervalMs("200")).toBe(1000);
    expect(readConfiguredPollIntervalMs("120000")).toBe(60000);

    const invalidEnvSource = resolveConfiguredDashboardDataSource("https://user:pass@bad.example");
    await expect(invalidEnvSource.getDashboardData()).rejects.toThrow(/credentials/i);
  });

  it("parses optional sender/device identifier aliases without breaking payloads missing them", () => {
    const parsed = parseBackendDashboardPayload({
      alerts: [
        {
          id: "m-sender-1",
          sender_id: "android-sender-01",
          type: "Medical",
          location: "Zone A",
          time: "2026-12-08T09:00:00Z",
          priority: "Critical",
        },
        {
          id: "m-device-2",
          deviceId: "dev-pixel-7",
          type: "Fire",
          location: "Zone B",
          time: "2026-12-08T09:02:00Z",
          priority: "High",
        },
        {
          id: "m-none-3",
          senderId: "   ",
          type: "Flood",
          location: "Zone C",
          time: "2026-12-08T09:03:00Z",
          priority: "Medium",
        },
      ],
      networkNodes: [],
      gatewayStatus: null,
      securityFeedStatus: "connected",
      securityEvents: [],
    });

    expect(parsed.alerts[0]?.senderDeviceId).toBe("android-sender-01");
    expect(parsed.alerts[1]?.senderDeviceId).toBe("dev-pixel-7");
    expect(parsed.alerts[2]?.senderDeviceId).toBeUndefined();

    const split = parseSplitContractOverview(
      {
        items: [
          {
            incident_id: "inc-dev-1",
            message_id: "msg-dev-1",
            device_id: "vivo-field-9",
            received_at: "2026-12-08T09:05:00Z",
            category: "Medical",
            priority: "Critical",
            location: { status: "LOCATION_UNAVAILABLE" },
          },
        ],
      },
      { items: [] },
      { items: [] },
    );
    expect(split.alerts[0]?.senderDeviceId).toBe("vivo-field-9");
  });

  it("validates finite GPS coordinates strictly and builds OpenStreetMap URLs only for valid positions", () => {
    const valid = {
      status: "LOCATION_AVAILABLE" as const,
      latitude: 12.9716,
      longitude: 77.5946,
    };
    expect(hasValidGpsCoordinates(valid)).toBe(true);
    expect(formatCoordinatePair(valid)).toBe("12.9716, 77.5946");
    expect(buildOpenStreetMapUrl(valid)).toBe(
      "https://www.openstreetmap.org/?mlat=12.9716&mlon=77.5946#map=16/12.9716/77.5946",
    );

    expect(hasValidGpsCoordinates(undefined)).toBe(false);
    expect(hasValidGpsCoordinates({ status: "LOCATION_UNAVAILABLE" })).toBe(false);
    expect(
      hasValidGpsCoordinates({
        status: "LOCATION_AVAILABLE",
        latitude: Number.NaN,
        longitude: 77.5946,
      }),
    ).toBe(false);
    expect(
      hasValidGpsCoordinates({
        status: "LOCATION_AVAILABLE",
        latitude: 12.9716,
        longitude: Number.POSITIVE_INFINITY,
      }),
    ).toBe(false);
    expect(
      hasValidGpsCoordinates({
        status: "LOCATION_AVAILABLE",
        latitude: 91,
        longitude: 77.5946,
      }),
    ).toBe(false);
    expect(
      hasValidGpsCoordinates({
        status: "LOCATION_AVAILABLE",
        latitude: 12.9716,
        longitude: -181,
      }),
    ).toBe(false);
    expect(
      hasValidGpsCoordinates({
        status: "LOCATION_AVAILABLE",
        latitude: "12.9716" as unknown as number,
        longitude: null as unknown as number,
      }),
    ).toBe(false);
    expect(buildOpenStreetMapUrl({ status: "LOCATION_UNAVAILABLE" })).toBeNull();
  });
});
