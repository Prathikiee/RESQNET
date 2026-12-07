import { describe, expect, it, vi } from "vitest";
import {
  createHttpDashboardDataSource,
  dashboardDataSource,
  parseBackendDashboardPayload,
  resolveConfiguredDashboardDataSource,
} from "./dashboardDataSource";
import { demoDashboardData } from "./demoData";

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
});
