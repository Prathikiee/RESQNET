import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { dashboardDataSource } from "./data/dashboardDataSource";
import { demoDashboardData } from "./data/demoData";
import type { DashboardData } from "./types/dashboard";
import App from "./App";

vi.mock("./data/dashboardDataSource", () => ({
  dashboardDataSource: {
    getDashboardData: vi.fn(),
  },
}));

function backendData(overrides: Partial<DashboardData> = {}): DashboardData {
  return {
    ...demoDashboardData,
    source: "backend",
    ...overrides,
  };
}

function metricCard(label: string): HTMLElement {
  const card = screen.getByText(label).closest("article");
  if (!card) {
    throw new Error(`Could not find summary card for ${label}.`);
  }
  return card;
}

async function renderDashboard(data: DashboardData) {
  vi.mocked(dashboardDataSource.getDashboardData).mockResolvedValue(data);
  render(<App />);
  await waitFor(() => {
    expect(screen.queryByText("Loading dashboard data…")).not.toBeInTheDocument();
  });
}

describe("RESQNET dashboard", () => {
  beforeEach(() => {
    vi.mocked(dashboardDataSource.getDashboardData).mockResolvedValue(
      demoDashboardData,
    );
  });

  it("renders the command center and its main navigation sections", async () => {
    render(<App />);

    expect(
      await screen.findByRole("heading", { name: "Emergency Command Center" }),
    ).toBeInTheDocument();
    const navigation = screen.getByRole("navigation");
    for (const section of [
      "Overview",
      "SOS Alerts",
      "Network Nodes",
      "Incident Map",
      "Security Events",
    ]) {
      expect(
        within(navigation).getByRole("link", { name: new RegExp(section) }),
      ).toBeVisible();
    }
  });

  it("links to the accessible SOS Alerts panel", async () => {
    await renderDashboard(demoDashboardData);

    const navigationLink = within(screen.getByRole("navigation")).getByRole(
      "link",
      { name: /SOS Alerts/ },
    );
    const alertsPanel = screen.getByRole("article", {
      name: "Incoming SOS alerts",
    });

    expect(navigationLink).toHaveAttribute("href", "#alerts");
    expect(document.getElementById("alerts")).toBe(alertsPanel);
  });

  it("links to the accessible static Incident Map placeholder", async () => {
    await renderDashboard(demoDashboardData);

    const navigationLink = within(screen.getByRole("navigation")).getByRole(
      "link",
      { name: /Incident Map/ },
    );
    const mapPanel = screen.getByRole("article", { name: "Incident map" });

    expect(navigationLink).toHaveAttribute("href", "#map");
    expect(document.getElementById("map")).toBe(mapPanel);
    expect(
      within(mapPanel).getByRole("heading", { name: "Incident map" }),
    ).toBeInTheDocument();
    expect(
      within(mapPanel).getByText("Map integration pending"),
    ).toBeInTheDocument();
    expect(
      within(mapPanel).getByText(
        "This map area is a placeholder. Real incident locations are not currently available.",
      ),
    ).toBeInTheDocument();
    expect(within(mapPanel).getByText("NO LIVE LOCATIONS")).toBeInTheDocument();
    expect(within(mapPanel).getByText("⌖")).toHaveAttribute(
      "aria-hidden",
      "true",
    );
  });

  it("shows summary cards populated with demo data", async () => {
    await renderDashboard(demoDashboardData);

    expect(metricCard("SOS ALERTS")).toHaveTextContent("03");
    expect(metricCard("NETWORK NODES")).toHaveTextContent("—");
    expect(metricCard("GATEWAY STATUS")).toHaveTextContent("Not connected");
    expect(metricCard("SECURITY EVENTS")).toHaveTextContent("0");
    expect(metricCard("SECURITY EVENTS")).toHaveTextContent(
      "Awaiting security event data",
    );
    expect(screen.getByText("Demo mode · Not connected")).toBeInTheDocument();
  });

  it.each(["Connected", "Not connected", "Unknown"] as const)(
    "renders the %s gateway state and supplied detail",
    async (connectionState) => {
      const detail = "Gateway detail supplied by the data source";
      await renderDashboard(
        backendData({
          gatewayStatus: { connectionState, detail },
        }),
      );

      const gatewayCard = screen.getByRole("article", {
        name: "GATEWAY STATUS",
      });
      expect(gatewayCard).toHaveTextContent(connectionState);
      expect(gatewayCard).toHaveTextContent(detail);
    },
  );

  it("links Network Nodes navigation to the dedicated panel and shows its empty state", async () => {
    await renderDashboard(demoDashboardData);

    const navigationLink = within(screen.getByRole("navigation")).getByRole(
      "link",
      { name: /Network Nodes/ },
    );
    const nodesPanel = screen.getByRole("region", { name: "Network nodes" });

    expect(navigationLink).toHaveAttribute("href", "#nodes");
    expect(document.getElementById("nodes")).toBe(nodesPanel);
    expect(
      within(nodesPanel).getByText("No network nodes available"),
    ).toBeInTheDocument();
    expect(
      within(nodesPanel).getByText(
        "Node records will appear here when supplied by the RESQNET data source.",
      ),
    ).toBeInTheDocument();
    expect(within(nodesPanel).queryByRole("list")).not.toBeInTheDocument();
  });

  it("renders supplied network nodes with their names, IDs, and statuses", async () => {
    const data = backendData({
      networkNodes: [
        {
          id: "node-001",
          name: "North relay",
          status: "Online",
        },
        {
          id: "node-002",
          name: "West relay",
          status: "Offline",
        },
        {
          id: "node-003",
          name: "Unknown relay",
          status: "Unknown",
        },
      ],
    });
    await renderDashboard(data);

    const nodesPanel = screen.getByRole("region", { name: "Network nodes" });
    const nodeCards = within(nodesPanel).getAllByRole("listitem");

    expect(nodeCards).toHaveLength(3);
    for (const [index, node] of data.networkNodes.entries()) {
      expect(nodeCards[index]).toHaveTextContent(node.name);
      expect(nodeCards[index]).toHaveTextContent(node.id);
      expect(nodeCards[index]).toHaveTextContent(node.status);
    }
    expect(metricCard("NETWORK NODES")).toHaveTextContent("3");
    expect(
      within(nodesPanel).queryByText("No network nodes available"),
    ).not.toBeInTheDocument();
  });

  it("renders long supplied node names and IDs", async () => {
    const longName = "North relay ".repeat(12).trim();
    const longId = "node-id-".repeat(16);
    await renderDashboard(
      backendData({
        networkNodes: [{ id: longId, name: longName, status: "Online" }],
      }),
    );

    const nodesPanel = screen.getByRole("region", { name: "Network nodes" });
    const nodeCard = within(nodesPanel).getByRole("listitem");

    expect(within(nodeCard).getByRole("heading", { name: longName })).toBeVisible();
    expect(within(nodeCard).getByText(longId)).toBeVisible();
    expect(within(nodeCard).getByText(longId)).toHaveClass("node-field-value");
  });

  it("shows loading state while node records are pending", () => {
    vi.mocked(dashboardDataSource.getDashboardData).mockImplementation(
      () => new Promise<DashboardData>(() => {}),
    );
    render(<App />);

    const nodesPanel = screen.getByRole("region", { name: "Network nodes" });
    expect(
      within(nodesPanel).getByText("Loading network node data…", {
        selector: ".nodes-empty strong",
      }),
    ).toBeInTheDocument();
    expect(within(nodesPanel).getByRole("status")).toHaveTextContent(
      "Loading network node data…",
    );
  });

  it("shows the node data-source error state without substituting demo nodes", async () => {
    vi.mocked(dashboardDataSource.getDashboardData).mockRejectedValue(
      new Error("Dashboard data unavailable"),
    );
    render(<App />);

    const nodesPanel = screen.getByRole("region", { name: "Network nodes" });
    expect(
      await within(nodesPanel).findByText("Network node data unavailable", {
        selector: ".nodes-empty strong",
      }),
    ).toBeInTheDocument();
    expect(within(nodesPanel).getByRole("status")).toHaveTextContent(
      "Network node data unavailable",
    );
    expect(within(nodesPanel).queryByRole("list")).not.toBeInTheDocument();
    expect(within(nodesPanel).queryByText("North relay")).not.toBeInTheDocument();
  });

  it("renders demo SOS alerts with their priority values", async () => {
    await renderDashboard(demoDashboardData);

    const alertPanel = screen
      .getByRole("heading", { name: "Incoming SOS alerts" })
      .closest("article");
    if (!alertPanel) {
      throw new Error("Could not find the SOS alerts panel.");
    }
    const alertList = within(alertPanel).getByRole("list");
    const alertRows = within(alertList).getAllByRole("listitem");
    expect(alertRows).toHaveLength(3);
    expect(within(alertRows[0]).getByText("!")).toHaveAttribute(
      "aria-hidden",
      "true",
    );
    expect(
      within(alertRows[0]).getByRole("button", {
        name: "Dismiss demo alert SOS-001: Medical emergency",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("Medical emergency")).toBeInTheDocument();
    expect(screen.getByText("SOS-001")).toBeInTheDocument();
    expect(screen.getByText("Demo location A")).toBeInTheDocument();
    expect(screen.getByText("Flood rescue")).toBeInTheDocument();
    expect(screen.getByText("General assistance")).toBeInTheDocument();
    expect(screen.getAllByText("Critical")).toHaveLength(2);
    expect(screen.getAllByText("High")).toHaveLength(2);
    expect(screen.getAllByText("Medium")).toHaveLength(2);
  });

  it("shows verification details when a source supplies them", async () => {
    const data = backendData({
      alerts: [
        { ...demoDashboardData.alerts[0], verificationStatus: "Verified" },
        { ...demoDashboardData.alerts[1], verificationStatus: "Pending" },
      ],
    });
    await renderDashboard(data);

    expect(screen.getByText("Verified")).toBeInTheDocument();
    expect(screen.getByText("Pending")).toBeInTheDocument();
  });

  it("omits verification details when the optional field is absent", async () => {
    await renderDashboard(demoDashboardData);

    expect(screen.queryByText("Verified")).not.toBeInTheDocument();
    expect(screen.queryByText("Pending")).not.toBeInTheDocument();
  });

  it("filters alerts to the selected priority", async () => {
    const user = userEvent.setup();
    await renderDashboard(demoDashboardData);

    await user.selectOptions(screen.getByLabelText("Filter by priority"), "High");

    expect(screen.getByText("Flood rescue")).toBeInTheDocument();
    expect(screen.queryByText("Medical emergency")).not.toBeInTheDocument();
    expect(screen.queryByText("General assistance")).not.toBeInTheDocument();
  });

  it("supports exactly the available alert priority filters", async () => {
    const user = userEvent.setup();
    await renderDashboard(demoDashboardData);

    const filter = screen.getByLabelText("Filter by priority");
    expect(
      within(filter).getAllByRole("option").map((option) => option.textContent),
    ).toEqual(["All priorities", "Critical", "High", "Medium"]);

    await user.selectOptions(filter, "Critical");
    expect(screen.getByText("Medical emergency")).toBeInTheDocument();
    expect(screen.queryByText("Flood rescue")).not.toBeInTheDocument();
    expect(screen.queryByText("General assistance")).not.toBeInTheDocument();

    await user.selectOptions(filter, "Medium");
    expect(screen.getByText("General assistance")).toBeInTheDocument();
    expect(screen.queryByText("Medical emergency")).not.toBeInTheDocument();
    expect(screen.queryByText("Flood rescue")).not.toBeInTheDocument();

    await user.selectOptions(filter, "All");
    expect(screen.getByText("Medical emergency")).toBeInTheDocument();
    expect(screen.getByText("Flood rescue")).toBeInTheDocument();
    expect(screen.getByText("General assistance")).toBeInTheDocument();
  });

  it("shows the empty filter result when no alert matches", async () => {
    const data = backendData({
      alerts: [demoDashboardData.alerts[0]],
    });
    const user = userEvent.setup();
    await renderDashboard(data);

    await user.selectOptions(
      screen.getByLabelText("Filter by priority"),
      "Medium",
    );

    expect(screen.getByText("No alerts match this filter.")).toBeInTheDocument();
  });

  it("dismisses a demo alert from the list and summary count", async () => {
    const user = userEvent.setup();
    await renderDashboard(demoDashboardData);

    await user.click(
      screen.getByRole("button", {
        name: "Dismiss demo alert SOS-001: Medical emergency",
      }),
    );

    expect(screen.queryByText("Medical emergency")).not.toBeInTheDocument();
    expect(metricCard("SOS ALERTS")).toHaveTextContent("02");
    expect(screen.getByText(
      "Demo alert SOS-001 (Medical emergency) was dismissed from this temporary view.",
      { selector: ".visually-hidden" },
    )).toHaveTextContent(
      "Demo alert SOS-001 (Medical emergency) was dismissed from this temporary view.",
    );
  });

  it("dismisses a demo alert while its priority filter is active", async () => {
    const user = userEvent.setup();
    await renderDashboard(demoDashboardData);

    await user.selectOptions(screen.getByLabelText("Filter by priority"), "High");
    await user.click(
      screen.getByRole("button", {
        name: "Dismiss demo alert SOS-002: Flood rescue",
      }),
    );

    expect(screen.getByText("No alerts match this filter.")).toBeInTheDocument();
    expect(screen.queryByText("Flood rescue")).not.toBeInTheDocument();
    expect(metricCard("SOS ALERTS")).toHaveTextContent("02");
    expect(
      screen.getByText(
        "Demo alert SOS-002 (Flood rescue) was dismissed from this temporary view.",
        { selector: ".visually-hidden" },
      ),
    ).toBeInTheDocument();
  });

  it("supports keyboard focus and native Enter activation for demo dismissal", async () => {
    const user = userEvent.setup();
    await renderDashboard(demoDashboardData);

    const dismissButton = screen.getByRole("button", {
      name: "Dismiss demo alert SOS-001: Medical emergency",
    });
    dismissButton.focus();
    expect(dismissButton).toHaveFocus();

    await user.keyboard("{Enter}");

    expect(screen.queryByText("Medical emergency")).not.toBeInTheDocument();
    expect(
      screen.getByText(
        "Demo alert SOS-001 (Medical emergency) was dismissed from this temporary view.",
        { selector: ".visually-hidden" },
      ),
    ).toBeInTheDocument();
  });

  it("does not show demo dismissal controls for backend-shaped alerts", async () => {
    await renderDashboard(
      backendData({ alerts: [demoDashboardData.alerts[0]] }),
    );

    expect(screen.getByText("Medical emergency")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Dismiss demo alert/ }),
    ).not.toBeInTheDocument();
  });

  it("renders an empty alert list", async () => {
    await renderDashboard(backendData({ alerts: [] }));

    expect(screen.getByText("No alerts match this filter.")).toBeInTheDocument();
    expect(metricCard("SOS ALERTS")).toHaveTextContent("00");
    expect(
      screen.queryByRole("button", { name: /Dismiss demo alert/ }),
    ).not.toBeInTheDocument();
  });

  it("shows loading state for alerts while dashboard data is pending", () => {
    vi.mocked(dashboardDataSource.getDashboardData).mockImplementation(
      () => new Promise<DashboardData>(() => {}),
    );
    render(<App />);

    expect(screen.getByText("Loading dashboard data…")).toBeInTheDocument();
    expect(
      screen.getByRole("article", { name: "Incoming SOS alerts" }),
    ).toBeInTheDocument();
  });

  it("shows data-source errors in the alert list instead of demo alerts", async () => {
    vi.mocked(dashboardDataSource.getDashboardData).mockRejectedValue(
      new Error("SOS alert data unavailable"),
    );
    render(<App />);

    expect(
      await screen.findByText("SOS alert data unavailable", {
        selector: ".alert-list .empty-state",
      }),
    ).toBeInTheDocument();
    expect(screen.queryByText("Medical emergency")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Dismiss demo alert/ }),
    ).not.toBeInTheDocument();
  });

  it("shows demo mode and the disconnected security-feed state", async () => {
    await renderDashboard(demoDashboardData);

    expect(screen.getByText("Demo data · Feed not connected")).toBeInTheDocument();
    expect(
      screen.getByText("Demo data; no live security feed connected"),
    ).toBeInTheDocument();
  });

  it("shows a connected feed only when the data reports connected", async () => {
    await renderDashboard(
      backendData({ securityFeedStatus: "connected", securityEvents: [] }),
    );

    expect(screen.getByText("Feed connected")).toBeInTheDocument();
    expect(
      screen.getByText("Security feed connected; no events reported"),
    ).toBeInTheDocument();
  });

  it("distinguishes an unknown security-feed status", async () => {
    await renderDashboard(
      backendData({ securityFeedStatus: "unknown", securityEvents: [] }),
    );

    expect(screen.getByText("Feed status unknown")).toBeInTheDocument();
    expect(screen.getByText("Security feed status unknown")).toBeInTheDocument();
    expect(
      within(screen.getByRole("region", { name: "Security event monitoring" }))
        .getByRole("status"),
    ).toHaveTextContent("Feed status unknown");
  });

  it("shows the empty security-event state for a disconnected feed", async () => {
    await renderDashboard(
      backendData({ securityFeedStatus: "not-connected", securityEvents: [] }),
    );

    expect(screen.getByText("Feed not connected")).toBeInTheDocument();
    expect(screen.getByText("Security feed not connected")).toBeInTheDocument();
    const securityPanel = screen.getByRole("region", {
      name: "Security event monitoring",
    });
    expect(
      within(securityPanel).getByText("!", { selector: ".security-icon" }),
    ).toHaveAttribute("aria-hidden", "true");
  });

  it("announces the initial security-feed loading state without claiming there are no events", () => {
    vi.mocked(dashboardDataSource.getDashboardData).mockImplementation(
      () => new Promise<DashboardData>(() => {}),
    );
    render(<App />);

    const securityPanel = screen.getByRole("region", {
      name: "Security event monitoring",
    });
    expect(within(securityPanel).getByText("Checking feed")).toBeInTheDocument();
    expect(within(securityPanel).getByText("Checking security feed")).toBeInTheDocument();
    expect(within(securityPanel).getByRole("status")).toHaveTextContent(
      "Checking feed. Security event status is loading.",
    );
    expect(
      within(securityPanel).queryByText(/no events reported|no events received/i),
    ).not.toBeInTheDocument();
  });

  it("renders multiple supplied events with semantic time markup and an accessible panel name", async () => {
    await renderDashboard(
      backendData({
        securityFeedStatus: "connected",
        securityEvents: [
          {
            id: "SEC-001",
            description: "Invalid signature detected",
            time: "10:44 AM",
          },
          {
            id: "SEC-002",
            description: "Suspicious node activity reported",
            time: "11:02 AM",
          },
        ],
      }),
    );

    const securityPanel = screen.getByRole("region", {
      name: "Security event monitoring",
    });
    const eventList = within(securityPanel).getByRole("list");
    const events = within(eventList).getAllByRole("listitem");
    expect(events).toHaveLength(2);
    expect(events[0]).toHaveTextContent("Invalid signature detected");
    expect(events[1]).toHaveTextContent("Suspicious node activity reported");

    const eventTime = events[0].querySelector("time");
    expect(eventTime).toHaveTextContent("10:44 AM");
    expect(eventTime).not.toHaveAttribute("datetime");
    expect(events[1].querySelector("time")).toHaveTextContent("11:02 AM");
    expect(within(securityPanel).getByRole("status")).toHaveTextContent(
      "2 security events supplied",
    );
  });

  it("handles absent gateway details without inventing a connection state", async () => {
    await renderDashboard(backendData({ gatewayStatus: null }));

    expect(metricCard("GATEWAY STATUS")).toHaveTextContent("Awaiting gateway data");
    expect(metricCard("GATEWAY STATUS")).not.toHaveTextContent("Connected");
  });

  it("displays data-source errors instead of showing demo data", async () => {
    vi.mocked(dashboardDataSource.getDashboardData).mockRejectedValue(
      new Error("Dashboard data unavailable"),
    );
    render(<App />);

    expect(
      await screen.findByText("Dashboard data unavailable"),
    ).toBeInTheDocument();
    expect(screen.getByText("Feed unavailable")).toBeInTheDocument();
    expect(
      screen.getByText("Security event data unavailable"),
    ).toBeInTheDocument();
    const securityPanel = screen.getByRole("region", {
      name: "Security event monitoring",
    });
    expect(within(securityPanel).getByRole("status")).toHaveTextContent(
      "Feed unavailable. Security event data unavailable.",
    );
    expect(within(securityPanel).getByText("Security event data unavailable")
      .closest(".security-empty")).toHaveClass("security-empty--error");
    expect(within(securityPanel).getByText("!")
      .closest(".security-icon")).not.toHaveClass("security-icon--connected");
    expect(screen.queryByText("Medical emergency")).not.toBeInTheDocument();
  });

  it("uses a safe message when a data-source rejection is not an Error", async () => {
    vi.mocked(dashboardDataSource.getDashboardData).mockRejectedValue(
      "unexpected failure",
    );
    render(<App />);

    expect(
      await screen.findByText("Unable to load dashboard data."),
    ).toBeInTheDocument();
    expect(screen.getByText("Feed unavailable")).toBeInTheDocument();
  });

  it("renders delivery state, security breakdown, and live GPS coordinates plot for verified backend alerts", async () => {
    await renderDashboard(
      backendData({
        alerts: [
          {
            id: "GW-SOS-42",
            type: "Medical",
            description: "Patient unconscious near west gate",
            location: "12.9716, 77.5946 (±6m)",
            locationDetails: {
              status: "LOCATION_AVAILABLE",
              latitude: 12.9716,
              longitude: 77.5946,
              accuracyMeters: 6,
            },
            time: "2026-12-07T15:00:00Z",
            priority: "Critical",
            deliveryState: "DELIVERED_TO_DASHBOARD",
            batteryLevelPercent: 72,
            securityMetadata: {
              signatureState: "SIGNATURE_VERIFIED",
              senderAuthorizationState: "SENDER_AUTHORIZED",
              payloadState: "DECRYPTED_SUCCESS",
              replayState: "CLEAR",
            },
            verificationStatus: "Verified",
          },
        ],
        gatewayStatus: {
          connectionState: "Connected",
          detail: "Local Gateway listening",
        },
        securityFeedStatus: "connected",
        securityEvents: [],
      }),
    );

    expect(screen.getByText("Patient unconscious near west gate")).toBeInTheDocument();
    expect(screen.getByText("DELIVERED_TO_DASHBOARD")).toBeInTheDocument();
    expect(screen.getByText("SIGNATURE_VERIFIED")).toBeInTheDocument();
    expect(screen.getByText("SENDER_AUTHORIZED")).toBeInTheDocument();
    expect(screen.getByText("DECRYPTED_SUCCESS")).toBeInTheDocument();
    expect(screen.getByText("CLEAR")).toBeInTheDocument();
    expect(screen.getByText("Battery 72%")).toBeInTheDocument();
    expect(screen.getByText("Live Gateway · Connected")).toBeInTheDocument();

    const mapPanel = screen.getByRole("article", { name: "Incident map" });
    expect(
      within(mapPanel).getByRole("img", { name: "Verified incident coordinates plot" }),
    ).toBeInTheDocument();
    expect(within(mapPanel).getByText(/12\.9716/)).toBeInTheDocument();
    expect(within(mapPanel).queryByText("NO LIVE LOCATIONS")).not.toBeInTheDocument();
  });

  it("connects to a live HTTP Gateway URL at runtime and can switch back to Demo Data", async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        alerts: [
          {
            id: "LIVE-HTTP-1",
            type: "Fire",
            description: "Live HTTP Gateway incident",
            location: "Location unavailable",
            time: "2026-12-07T15:05:00Z",
            priority: "Critical",
            deliveryState: "DELIVERED_TO_DASHBOARD",
            securityMetadata: {
              signatureState: "SIGNATURE_VERIFIED",
              senderAuthorizationState: "SENDER_AUTHORIZED",
              payloadState: "DECRYPTED_SUCCESS",
              replayState: "CLEAR",
            },
          },
        ],
        networkNodes: [{ id: "gw-local", name: "Gateway Node", status: "Online" }],
        gatewayStatus: { connectionState: "Connected", detail: "Online at 127.0.0.1:8080" },
        securityFeedStatus: "connected",
        securityEvents: [],
      }),
    } as Response);

    try {
      await renderDashboard(demoDashboardData);
      expect(screen.getByText("Demo mode · Not connected")).toBeInTheDocument();

      await user.type(
        screen.getByLabelText("Gateway API URL"),
        "http://127.0.0.1:8080",
      );
      await user.click(screen.getByRole("button", { name: "Connect Gateway" }));

      expect(await screen.findByText("Live HTTP Gateway incident")).toBeInTheDocument();
      expect(screen.getByText("Gateway Node")).toBeInTheDocument();
      expect(screen.queryByText("Medical emergency")).not.toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: "Use Demo Data" }));
      expect(await screen.findByText("Medical emergency")).toBeInTheDocument();
      expect(screen.getByText("Demo mode · Not connected")).toBeInTheDocument();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("renders DTN telemetry, node transport, and supports live SOS dispatcher acknowledgement", async () => {
    const user = userEvent.setup();
    let isAcknowledged = false;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/acknowledge") && init?.method === "POST") {
        isAcknowledged = true;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            message_id: "SOS-ACK-1",
            incident_id: "inc-SOS-ACK-1",
            acknowledgement_id: "dack-777",
            acknowledged_at: "2026-12-07T18:10:00Z",
            acknowledged_by: "command-dispatcher",
            duplicate: false,
          }),
        } as Response;
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          alerts: [
            {
              id: "SOS-ACK-1",
              type: "Medical",
              description: "Dispatcher ack flow check",
              location: "12.9716, 77.5946",
              time: "2026-12-07T18:05:00Z",
              priority: "Critical",
              deliveryState: "DELIVERED_TO_DASHBOARD",
              ...(isAcknowledged
                ? {
                    acknowledgedAt: "2026-12-07T18:10:00Z",
                    acknowledgedBy: "command-dispatcher",
                  }
                : {}),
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
              id: "ble:vivo-peer",
              name: "BLE Peer vivo (-49 dBm)",
              status: "Online",
              transport: "BLE",
              rssiDbm: -49,
            },
          ],
          gatewayStatus: { connectionState: "Connected", detail: "Online" },
          securityFeedStatus: "connected",
          securityEvents: [
            {
              id: "evt-ack-check",
              description: "Verified & decrypted SOS",
              time: "2026-12-07T18:05:01Z",
              eventType: "SIGNATURE_VERIFIED",
              severity: "INFO",
            },
          ],
          dtnTelemetry: {
            totalEnvelopes: 2,
            queuedOffline: 1,
            transmitting: 0,
            forwardedToPeer: 0,
            deliveredToGateway: 1,
            expired: 0,
            failed: 0,
          },
          trustSummary: {
            mode: "LOCAL_DEMO_GENERATED",
            localGatewayDecryptionReady: true,
          },
          server_time: "2026-12-07T18:05:05Z",
        }),
      } as Response;
    });

    try {
      await renderDashboard(demoDashboardData);
      await user.type(
        screen.getByLabelText("Gateway API URL"),
        "http://127.0.0.1:8080",
      );
      await user.click(screen.getByRole("button", { name: "Connect Gateway" }));

      expect(await screen.findByText("Dispatcher ack flow check")).toBeInTheDocument();
      expect(screen.getByText(/DTN Queue: Pending 1/)).toBeInTheDocument();
      expect(screen.getByText(/Decrypt Ready: Yes/)).toBeInTheDocument();
      expect(screen.getByText("BLE (-49 dBm)")).toBeInTheDocument();
      expect(screen.getAllByText("SIGNATURE_VERIFIED")).toHaveLength(2);
      expect(screen.getByText("INFO")).toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: "Acknowledge SOS alert SOS-ACK-1" }));
      expect(await screen.findByText(/Acknowledged · command-dispatcher/)).toBeInTheDocument();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("inspects full SOS incident details in Dispatch Workspace and handles missing optional fields as Not available", async () => {
    const user = userEvent.setup();
    await renderDashboard(
      backendData({
        alerts: [
          {
            id: "MSG-FULL-1",
            incidentId: "INC-FULL-001",
            senderDeviceId: "vivo-node-2355i",
            type: "Medical emergency",
            description: "Cardiac distress reported inside shelter sector 4.",
            location: "Sector 4 Shelter, Mangalore",
            locationDetails: {
              status: "LOCATION_AVAILABLE",
              latitude: 12.9141,
              longitude: 74.856,
              accuracyMeters: 5,
            },
            time: "2026-12-08T10:00:00Z",
            priority: "Critical",
            deliveryState: "DELIVERED_TO_DASHBOARD",
            batteryLevelPercent: 64,
            verificationStatus: "Verified",
          },
          {
            id: "MSG-SPARSE-2",
            type: "Road blockage",
            location: "Location unavailable",
            time: "2026-12-08T10:05:00Z",
            priority: "High",
          },
        ],
      }),
    );

    const detailPanel = screen.getByRole("region", { name: "Incident details" });
    expect(within(detailPanel).getByText("No incident selected")).toBeInTheDocument();

    const firstRowTrigger = screen.getByRole("button", { name: /Medical emergency/ });
    await user.click(firstRowTrigger);

    expect(firstRowTrigger.closest("li")).toHaveClass("selected");
    expect(firstRowTrigger).toHaveAttribute("aria-pressed", "true");
    expect(within(detailPanel).getByText("INC-FULL-001")).toBeInTheDocument();
    expect(within(detailPanel).getByText("Cardiac distress reported inside shelter sector 4.")).toBeInTheDocument();
    expect(within(detailPanel).getByText("12.914100")).toBeInTheDocument();
    expect(within(detailPanel).getByText("74.856000")).toBeInTheDocument();
    expect(within(detailPanel).getByText("Sector 4 Shelter, Mangalore")).toBeInTheDocument();
    expect(within(detailPanel).getByText("2026-12-08T10:00:00Z")).toBeInTheDocument();
    expect(within(detailPanel).getByText("DELIVERED_TO_DASHBOARD")).toBeInTheDocument();
    expect(within(detailPanel).getByText("vivo-node-2355i")).toBeInTheDocument();
    expect(within(detailPanel).getByText("64%")).toBeInTheDocument();
    expect(within(detailPanel).getByText("Verified")).toBeInTheDocument();
    expect(within(detailPanel).getByRole("button", { name: "Open in OpenStreetMap" })).toBeEnabled();
    expect(within(detailPanel).getByRole("button", { name: "Copy coordinates" })).toBeEnabled();

    const secondRowTrigger = screen.getByRole("button", { name: /Road blockage/ });
    await user.click(secondRowTrigger);

    expect(secondRowTrigger.closest("li")).toHaveClass("selected");
    expect(firstRowTrigger.closest("li")).not.toHaveClass("selected");
    expect(within(detailPanel).getByText("MSG-SPARSE-2", { selector: ".detail-fields strong" })).toBeInTheDocument();
    expect(within(detailPanel).getAllByText("Not available").length).toBeGreaterThanOrEqual(7);
    expect(within(detailPanel).getByRole("button", { name: "Open in OpenStreetMap" })).toBeDisabled();
    expect(within(detailPanel).getByRole("button", { name: "Copy coordinates" })).toBeDisabled();
  });

  it("supports copy-coordinates and OpenStreetMap navigation only for validated coordinates", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
    const openSpy = vi.spyOn(window, "open").mockImplementation(() => null);

    try {
      await renderDashboard(
        backendData({
          alerts: [
            {
              id: "GPS-VALID-1",
              incidentId: "INC-GPS-1",
              type: "Medical emergency",
              location: "12.9716, 77.5946",
              locationDetails: {
                status: "LOCATION_AVAILABLE",
                latitude: 12.9716,
                longitude: 77.5946,
              },
              time: "2026-12-08T10:15:00Z",
              priority: "Critical",
            },
            {
              id: "GPS-INVALID-2",
              type: "Landslide",
              location: "Unverified string",
              locationDetails: {
                status: "LOCATION_AVAILABLE",
                latitude: 120,
                longitude: Number.NaN,
              },
              time: "2026-12-08T10:16:00Z",
              priority: "Medium",
            },
          ],
        }),
      );

      const mapPanel = screen.getByRole("article", { name: "Incident map" });
      expect(mapPanel.querySelectorAll(".leaflet-marker-icon")).toHaveLength(1);

      await user.click(screen.getByRole("button", { name: /Medical emergency/ }));
      const detailPanel = screen.getByRole("region", { name: "Incident details" });

      await user.click(within(detailPanel).getByRole("button", { name: "Copy coordinates" }));
      expect(writeText).toHaveBeenCalledWith("12.9716, 77.5946");
      expect(within(detailPanel).getByText("Copied coordinates: 12.9716, 77.5946")).toBeInTheDocument();

      await user.click(within(detailPanel).getByRole("button", { name: "Open in OpenStreetMap" }));
      expect(openSpy).toHaveBeenCalledWith(
        "https://www.openstreetmap.org/?mlat=12.9716&mlon=77.5946#map=16/12.9716/77.5946",
        "_blank",
        "noopener,noreferrer",
      );

      await user.click(screen.getByRole("button", { name: /Landslide/ }));
      expect(within(detailPanel).getByRole("button", { name: "Open in OpenStreetMap" })).toBeDisabled();
      expect(within(detailPanel).getByRole("button", { name: "Copy coordinates" })).toBeDisabled();
    } finally {
      openSpy.mockRestore();
    }
  });

  it("renders interactive priority markers, legend, zoom controls, filter independence, and marker-to-queue sync", async () => {
    const user = userEvent.setup();
    await renderDashboard(
      backendData({
        alerts: [
          {
            id: "MAP-CRIT-1",
            incidentId: "INC-MAP-1",
            type: "Structural collapse",
            description: "Bridge pier damaged near riverfront",
            location: "12.9716, 77.5946",
            locationDetails: { status: "LOCATION_AVAILABLE", latitude: 12.9716, longitude: 77.5946 },
            time: "2026-12-08T10:20:00Z",
            priority: "Critical",
          },
          {
            id: "MAP-HIGH-2",
            incidentId: "INC-MAP-2",
            type: "Power outage",
            description: "Substation feeder tripped",
            location: "12.9810, 77.6050",
            locationDetails: { status: "LOCATION_AVAILABLE", latitude: 12.981, longitude: 77.605 },
            time: "2026-12-08T10:21:00Z",
            priority: "High",
          },
          {
            id: "MAP-MED-3",
            incidentId: "INC-MAP-3",
            type: "Supply request",
            description: "Clean water packets needed at school camp",
            location: "12.9610, 77.5840",
            locationDetails: { status: "LOCATION_AVAILABLE", latitude: 12.961, longitude: 77.584 },
            time: "2026-12-08T10:22:00Z",
            priority: "Medium",
          },
          {
            id: "MAP-NOGPS-4",
            type: "Offline check-in",
            location: "Location unavailable",
            time: "2026-12-08T10:23:00Z",
            priority: "High",
          },
        ],
      }),
    );

    const mapPanel = screen.getByRole("article", { name: "Incident map" });
    expect(within(mapPanel).getByText("3 MAPPED")).toBeInTheDocument();
    expect(mapPanel.querySelector(".incident-marker--critical")).toBeInTheDocument();
    expect(mapPanel.querySelector(".incident-marker--high")).toBeInTheDocument();
    expect(mapPanel.querySelector(".incident-marker--medium")).toBeInTheDocument();
    expect(mapPanel.querySelector(".leaflet-control-zoom-in")).toBeInTheDocument();
    expect(mapPanel.querySelector(".leaflet-control-zoom-out")).toBeInTheDocument();

    const legend = within(mapPanel).getByLabelText("Map marker priority legend");
    expect(within(legend).getByText("Critical")).toBeInTheDocument();
    expect(within(legend).getByText("High")).toBeInTheDocument();
    expect(within(legend).getByText("Medium")).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Filter by priority"), "High");
    expect(screen.queryByRole("button", { name: /Structural collapse/ })).not.toBeInTheDocument();
    expect(mapPanel.querySelectorAll(".leaflet-marker-icon")).toHaveLength(3);

    await user.selectOptions(screen.getByLabelText("Filter by priority"), "All");
    const highMarker = mapPanel.querySelector('[title*="INC-MAP-2"]') as HTMLElement;
    expect(highMarker).toBeTruthy();
    await user.click(highMarker);

    expect(screen.getByRole("button", { name: /Power outage/ }).closest("li")).toHaveClass("selected");
    const detailPanel = screen.getByRole("region", { name: "Incident details" });
    expect(within(detailPanel).getByText("INC-MAP-2")).toBeInTheDocument();
    expect(mapPanel.querySelector(".leaflet-popup")).toHaveTextContent("Incident ID: INC-MAP-2");
    expect(mapPanel.querySelector(".leaflet-popup")).toHaveTextContent("Description: Substation feeder tripped");
    expect(mapPanel.querySelector(".leaflet-popup")).toHaveTextContent("Priority: High");

    await user.click(screen.getByRole("button", { name: /Supply request/ }));
    expect(within(detailPanel).getByText("INC-MAP-3")).toBeInTheDocument();
    expect(mapPanel.querySelector(".incident-marker--medium.is-selected")).toBeInTheDocument();
  });

  it("keeps selection across Gateway refresh when present and clears safely when removed", async () => {
    const user = userEvent.setup();
    let pollStage = 0;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      pollStage += 1;
      const alerts =
        pollStage <= 2
          ? [
              {
                id: "REF-1",
                incidentId: "INC-REF-1",
                type: "Medical emergency",
                location: "12.9716, 77.5946",
                locationDetails: { status: "LOCATION_AVAILABLE", latitude: 12.9716, longitude: 77.5946 },
                time: "2026-12-08T10:30:00Z",
                priority: "Critical",
              },
              ...(pollStage === 2
                ? [
                    {
                      id: "REF-2",
                      incidentId: "INC-REF-2",
                      type: "Fire",
                      location: "12.9800, 77.6000",
                      locationDetails: { status: "LOCATION_AVAILABLE", latitude: 12.98, longitude: 77.6 },
                      time: "2026-12-08T10:31:00Z",
                      priority: "High",
                    },
                  ]
                : []),
            ]
          : [
              {
                id: "REF-2",
                incidentId: "INC-REF-2",
                type: "Fire",
                location: "12.9800, 77.6000",
                locationDetails: { status: "LOCATION_AVAILABLE", latitude: 12.98, longitude: 77.6 },
                time: "2026-12-08T10:31:00Z",
                priority: "High",
              },
            ];
      return {
        ok: true,
        status: 200,
        json: async () => ({
          alerts,
          networkNodes: [],
          gatewayStatus: { connectionState: "Connected", detail: "Online" },
          securityFeedStatus: "connected",
          securityEvents: [],
        }),
      } as Response;
    });

    try {
      await renderDashboard(demoDashboardData);
      await user.type(screen.getByLabelText("Gateway API URL"), "http://127.0.0.1:8080");
      await user.click(screen.getByRole("button", { name: "Connect Gateway" }));

      const detailPanel = screen.getByRole("region", { name: "Incident details" });
      await user.click(await screen.findByRole("button", { name: /Medical emergency/ }));
      expect(within(detailPanel).getByText("INC-REF-1")).toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: "Refresh" }));
      expect(await screen.findByRole("button", { name: /Fire/ })).toBeInTheDocument();
      expect(within(detailPanel).getByText("INC-REF-1")).toBeInTheDocument();
      expect(screen.getByRole("article", { name: "Incident map" }).querySelectorAll(".leaflet-marker-icon")).toHaveLength(2);

      await user.click(screen.getByRole("button", { name: "Refresh" }));
      expect(await within(detailPanel).findByText("No incident selected")).toBeInTheDocument();
      expect(screen.getByRole("article", { name: "Incident map" }).querySelectorAll(".leaflet-marker-icon")).toHaveLength(1);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("shows No verified incident locations available for unlocated datasets and handles missing clipboard API safely", async () => {
    const user = userEvent.setup();
    const originalClipboard = navigator.clipboard;
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: undefined,
    });

    try {
      const longIncidentId = `INC-${"LONG1234-".repeat(10)}`;
      const longSenderId = `device-${"alpha-node-".repeat(8)}`;
      await renderDashboard(demoDashboardData);
      const mapPanel = screen.getByRole("article", { name: "Incident map" });
      expect(within(mapPanel).getByText("No verified incident locations available.")).toBeInTheDocument();
      expect(mapPanel.querySelectorAll(".leaflet-marker-icon")).toHaveLength(0);

      await renderDashboard(
        backendData({
          alerts: [
            {
              id: "CB-UNAVAIL-1",
              incidentId: longIncidentId,
              senderDeviceId: longSenderId,
              type: "Medical emergency",
              description: "Long description ".repeat(15).trim(),
              location: "Location unavailable",
              locationDetails: {
                status: "LOCATION_AVAILABLE",
                latitude: 12.9141,
                longitude: 74.856,
              },
              time: "2026-12-08T10:45:00Z",
              priority: "Critical",
            },
          ],
        }),
      );

      const triggers = screen.getAllByRole("button", { name: /Medical emergency/ });
      await user.click(triggers[triggers.length - 1]);
      const detailPanels = screen.getAllByRole("region", { name: "Incident details" });
      const activeDetail = detailPanels[detailPanels.length - 1];

      expect(within(activeDetail).getByText(longIncidentId)).toBeInTheDocument();
      expect(within(activeDetail).getByText(longSenderId)).toBeInTheDocument();
      await user.click(within(activeDetail).getByRole("button", { name: "Copy coordinates" }));
      expect(
        within(activeDetail).getByText("Clipboard API is unavailable in this browser."),
      ).toBeInTheDocument();
    } finally {
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: originalClipboard,
      });
    }
  });
});
