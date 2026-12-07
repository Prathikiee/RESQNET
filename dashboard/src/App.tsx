
import { useCallback, useEffect, useState } from "react";
import "./App.css";
import {
  createHttpDashboardDataSource,
  normalizeValidatedGatewayUrl,
  readConfiguredEnvApiBaseUrl,
  readConfiguredPollIntervalMs,
  readStoredGatewayUrl,
  writeStoredGatewayUrl,
} from "./data/backendSchema";
import { dashboardDataSource } from "./data/dashboardDataSource";
import type {
  AlertPriority,
  DashboardData,
} from "./types/dashboard";

function readInitialGatewayUrl(): string | null {
  if (typeof window !== "undefined") {
    const param = new URLSearchParams(window.location.search).get("gateway");
    if (param && param.trim().length > 0) {
      try {
        return normalizeValidatedGatewayUrl(param);
      } catch {
        return param.trim();
      }
    }
    const stored = readStoredGatewayUrl();
    if (stored) {
      return stored;
    }
  }
  return readConfiguredEnvApiBaseUrl();
}

function projectCoordinatesToPlot(
  points: Array<{ id: string; label: string; latitude: number; longitude: number }>,
): Array<{ id: string; label: string; x: number; y: number }> {
  if (points.length === 0) return [];
  const lats = points.map((p) => p.latitude);
  const lons = points.map((p) => p.longitude);
  const minLat = Math.min(...lats);
  const maxLat = Math.max(...lats);
  const minLon = Math.min(...lons);
  const maxLon = Math.max(...lons);
  const latSpan = maxLat - minLat;
  const lonSpan = maxLon - minLon;
  return points.map((p) => ({
    id: p.id,
    label: p.label,
    x: lonSpan === 0 ? 180 : 28 + ((p.longitude - minLon) / lonSpan) * 304,
    y: latSpan === 0 ? 90 : 152 - ((p.latitude - minLat) / latSpan) * 124,
  }));
}

function App() {
  const [runtimeGatewayUrl, setRuntimeGatewayUrl] = useState<string | null>(
    readInitialGatewayUrl,
  );
  const [gatewayUrlInput, setGatewayUrlInput] = useState<string>(
    () => readInitialGatewayUrl() ?? "",
  );
  const [dashboardData, setDashboardData] = useState<DashboardData | null>(null);
  const [alerts, setAlerts] = useState<DashboardData["alerts"]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [filter, setFilter] = useState<AlertPriority | "All">("All");
  const [dismissedAlertMessage, setDismissedAlertMessage] = useState("");
  const [acknowledgingId, setAcknowledgingId] = useState<string | null>(null);
  const [ackFeedback, setAckFeedback] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);

  const resolveActiveSource = useCallback(
    () =>
      runtimeGatewayUrl
        ? createHttpDashboardDataSource(runtimeGatewayUrl)
        : dashboardDataSource,
    [runtimeGatewayUrl],
  );

  const triggerLoad = useCallback(async () => {
    const activeSource = resolveActiveSource();
    const data = await activeSource.getDashboardData();
    setDashboardData(data);
    setAlerts(data.alerts);
    setLoadError(null);
  }, [resolveActiveSource]);

  useEffect(() => {
    let cancelled = false;

    const runFetch = async () => {
      try {
        const activeSource = runtimeGatewayUrl
          ? createHttpDashboardDataSource(runtimeGatewayUrl)
          : dashboardDataSource;
        const data = await activeSource.getDashboardData();
        if (!cancelled) {
          setDashboardData(data);
          setAlerts(data.alerts);
          setLoadError(null);
        }
      } catch (error: unknown) {
        if (!cancelled) {
          setDashboardData(null);
          setAlerts([]);
          setLoadError(
            error instanceof Error ? error.message : "Unable to load dashboard data.",
          );
        }
      }
    };

    void runFetch();

    const envApiConfigured = Boolean(readConfiguredEnvApiBaseUrl());
    const shouldPoll = Boolean(runtimeGatewayUrl) || envApiConfigured;
    if (!shouldPoll) {
      return () => {
        cancelled = true;
      };
    }
    const pollIntervalMs = readConfiguredPollIntervalMs();
    const timerId = window.setInterval(() => {
      void runFetch();
    }, pollIntervalMs);

    return () => {
      cancelled = true;
      window.clearInterval(timerId);
    };
  }, [runtimeGatewayUrl, refreshTick]);

  function handleConnectGateway(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = gatewayUrlInput.trim();
    if (!trimmed) {
      setLoadError("Enter a valid http:// or https:// RESQNET Gateway URL.");
      return;
    }
    let normalized = trimmed;
    try {
      createHttpDashboardDataSource(trimmed);
      normalized = normalizeValidatedGatewayUrl(trimmed) ?? trimmed;
    } catch (error: unknown) {
      setDashboardData(null);
      setAlerts([]);
      setLoadError(
        error instanceof Error ? error.message : "Configured RESQNET API base URL is invalid.",
      );
      return;
    }
    writeStoredGatewayUrl(normalized);
    setDashboardData(null);
    setAlerts([]);
    setLoadError(null);
    setRuntimeGatewayUrl(normalized);
    setGatewayUrlInput(normalized);
    setRefreshTick((t) => t + 1);
  }

  function handleDisconnectToDemo() {
    writeStoredGatewayUrl(null);
    const defaultEnvUrl = readConfiguredEnvApiBaseUrl();
    setDashboardData(null);
    setAlerts([]);
    setLoadError(null);
    setRuntimeGatewayUrl(defaultEnvUrl);
    setGatewayUrlInput(defaultEnvUrl ?? "");
    setRefreshTick((t) => t + 1);
  }

  async function handleAcknowledgeLiveAlert(id: string) {
    const activeSource = resolveActiveSource();
    if (!activeSource.acknowledgeAlert) {
      setAckFeedback("Connected data source does not support incident acknowledgement.");
      return;
    }
    setAcknowledgingId(id);
    setAckFeedback(null);
    try {
      const ack = await activeSource.acknowledgeAlert(id);
      setAckFeedback(
        `Acknowledged ${ack.messageId} (${ack.acknowledgementId}) at ${ack.acknowledgedAt}.`,
      );
      await triggerLoad();
    } catch (error: unknown) {
      setAckFeedback(
        error instanceof Error ? error.message : "Failed to acknowledge SOS incident.",
      );
    } finally {
      setAcknowledgingId(null);
    }
  }

  const liveLocatedAlerts =
    dashboardData?.source === "backend"
      ? alerts.filter(
          (alert) =>
            alert.locationDetails?.status === "LOCATION_AVAILABLE" &&
            typeof alert.locationDetails.latitude === "number" &&
            typeof alert.locationDetails.longitude === "number",
        )
      : [];
  const plottedCoordinates = projectCoordinatesToPlot(
    liveLocatedAlerts.map((alert) => ({
      id: alert.id,
      label: alert.type,
      latitude: alert.locationDetails!.latitude!,
      longitude: alert.locationDetails!.longitude!,
    })),
  );

  const visibleAlerts =
    filter === "All"
      ? alerts
      : alerts.filter((alert) => alert.priority === filter);
  const securityFeedStatusLabels = {
    connected: "Feed connected",
    "not-connected": "Feed not connected",
    unknown: "Feed status unknown",
  };
  const securityFeedStatus = dashboardData
    ? securityFeedStatusLabels[dashboardData.securityFeedStatus]
    : loadError
      ? "Feed unavailable"
      : "Checking feed";
  const securityEmptyState = loadError
    ? {
        variant: "error",
        icon: "!",
        title: "Security event data unavailable",
        detail: "Dashboard data could not be loaded. Security events are unavailable.",
      }
    : !dashboardData
      ? {
          variant: "loading",
          icon: "…",
          title: "Checking security feed",
          detail: "Waiting for the dashboard data source; event availability is not yet known.",
        }
      : dashboardData.securityFeedStatus === "connected"
        ? {
            variant: "connected",
            icon: "✓",
            title: "Security feed connected; no events reported",
            detail: "No security events were reported by the connected feed.",
          }
        : dashboardData.securityFeedStatus === "not-connected"
          ? {
              variant: dashboardData.source === "demo" ? "demo" : "not-connected",
              icon: "!",
              title: dashboardData.source === "demo"
                ? "Demo data; no live security feed connected"
                : "Security feed not connected",
              detail: dashboardData.source === "demo"
                ? "This demo contains no security events and has no live feed."
                : "No security events are available while the feed is not connected.",
            }
          : {
              variant: "unknown",
              icon: "?",
              title: "Security feed status unknown",
              detail: "The feed status is unknown; event availability cannot be confirmed.",
            };
  const securityBadgeState = loadError
    ? "error"
    : dashboardData
      ? dashboardData.securityFeedStatus
      : "loading";
  const securityAnnouncement = dashboardData
    ? `${dashboardData.source === "demo" ? "Demo data. " : ""}${securityFeedStatus}. ${
        dashboardData.securityEvents.length
          ? `${dashboardData.securityEvents.length} security event${dashboardData.securityEvents.length === 1 ? "" : "s"} supplied.`
          : securityEmptyState.title
      }`
    : loadError
      ? "Feed unavailable. Security event data unavailable."
      : "Checking feed. Security event status is loading.";

  function dismissDemoAlert(id: string, type: string) {
    setAlerts((current) =>
      current.filter((alert) => alert.id !== id),
    );
    setDismissedAlertMessage(
      `Demo alert ${id} (${type}) was dismissed from this temporary view.`,
    );
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">R</div>
          <div>
            <h1>RESQNET</h1>
            <span>EMERGENCY NETWORK</span>
          </div>
        </div>

        <div className="sidebar-label">COMMAND CENTER</div>

        <nav className="navigation">
          <a className="nav-link active" href="#overview">▦ Overview</a>
          <a className="nav-link" href="#alerts">⚠ SOS Alerts</a>
          <a className="nav-link" href="#nodes">◉ Network Nodes</a>
          <a className="nav-link" href="#map">⌖ Incident Map</a>
          <a className="nav-link" href="#security">⬡ Security Events</a>
        </nav>

        <div className="sidebar-footer">
          <span className="status-dot green" />
          <div>
            <strong>Local dashboard</strong>
            <small>
              {dashboardData?.source === "demo"
                ? "Demo mode · Not connected"
                : dashboardData?.source === "backend" &&
                    dashboardData.gatewayStatus?.connectionState === "Connected"
                  ? "Live Gateway · Connected"
                  : "Dashboard data source"}
            </small>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <span className="eyebrow">RESQNET / OPERATIONS</span>
            <h2>Emergency Command Center</h2>
          </div>
          <div className="topbar-controls">
            <form
              className="gateway-connect-form"
              onSubmit={handleConnectGateway}
            >
              <label className="visually-hidden" htmlFor="gateway-url-input">
                Gateway API URL
              </label>
              <input
                id="gateway-url-input"
                className="gateway-url-input"
                type="text"
                inputMode="url"
                placeholder="http://127.0.0.1:8080"
                value={gatewayUrlInput}
                onChange={(event) => setGatewayUrlInput(event.target.value)}
              />
              <button className="gateway-control-btn" type="submit">
                Connect Gateway
              </button>
              {runtimeGatewayUrl && (
                <>
                  <button
                    className="gateway-control-btn secondary"
                    type="button"
                    onClick={() => void triggerLoad()}
                  >
                    Refresh
                  </button>
                  <button
                    className="gateway-control-btn secondary"
                    type="button"
                    onClick={handleDisconnectToDemo}
                  >
                    Use Demo Data
                  </button>
                </>
              )}
            </form>
            <div className="system-status">
              <span className="status-dot green" />
              {runtimeGatewayUrl
                ? `Live Gateway · ${runtimeGatewayUrl}${
                    dashboardData?.serverTime ? ` · Synced ${dashboardData.serverTime}` : ""
                  }`
                : dashboardData?.source === "backend" && dashboardData.serverTime
                  ? `Live Backend · Synced ${dashboardData.serverTime}`
                  : "UI running locally"}
            </div>
          </div>
        </header>

        <section className="welcome" id="overview">
          <div>
            <span className="eyebrow light">OFFLINE EMERGENCY RESPONSE</span>
            <h2>Every alert matters.</h2>
            <p>
              Monitor SOS reports, network readiness and security events
              from one command center.
            </p>
          </div>
          <div className="welcome-symbol" aria-hidden="true">⌁</div>
        </section>

        <section className="metrics-grid" aria-label="Dashboard summary">
          <article className="metric-card">
            <span className="metric-label">SOS ALERTS</span>
            <strong>{alerts.length.toString().padStart(2, "0")}</strong>
            <span className="metric-note">
              {dashboardData?.source === "demo"
                ? "Sample dashboard records"
                : "Alert records supplied"}
            </span>
          </article>

          <article className="metric-card">
            <span className="metric-label">NETWORK NODES</span>
            <strong>{dashboardData?.networkNodes.length || "—"}</strong>
            <span className="metric-note">
              {dashboardData?.networkNodes.length
                ? "Node records supplied"
                : "Awaiting real node data"}
            </span>
          </article>

          <article
            className="metric-card gateway-card"
            aria-labelledby="gateway-status-label"
          >
            <span className="metric-label" id="gateway-status-label">
              GATEWAY STATUS
            </span>
            <strong
              className={`gateway-state gateway-state--${dashboardData?.gatewayStatus?.connectionState
                .toLowerCase()
                .replace(" ", "-") ?? "empty"}`}
            >
              <span className="gateway-state-dot" aria-hidden="true" />
              {dashboardData?.gatewayStatus?.connectionState ?? "—"}
            </strong>
            <span className="metric-note gateway-detail">
              {dashboardData?.gatewayStatus?.detail ?? "Awaiting gateway data"}
            </span>
          </article>

          <article className="metric-card">
            <span className="metric-label">SECURITY EVENTS</span>
            <strong>{dashboardData?.securityEvents.length ?? "—"}</strong>
            <span className="metric-note">
              {dashboardData?.securityEvents.length
                ? "Security event records supplied"
                : "Awaiting security event data"}
            </span>
          </article>
        </section>

        <section
          className="panel nodes-panel"
          id="nodes"
          aria-labelledby="nodes-title"
        >
          <div className="panel-heading">
            <div>
              <span className="eyebrow">NETWORK OVERVIEW</span>
              <h3 id="nodes-title">Network nodes</h3>
              <p className="nodes-intro">
                Node records supplied by the RESQNET data source.
              </p>
            </div>
            {(dashboardData?.dtnTelemetry || dashboardData?.trustSummary) && (
              <div className="telemetry-badges" aria-label="DTN Queue & Trust Summary">
                {dashboardData.dtnTelemetry && (
                  <span className="security-chip">
                    DTN Queue: Pending {dashboardData.dtnTelemetry.queuedOffline + dashboardData.dtnTelemetry.transmitting} · Forwarded {dashboardData.dtnTelemetry.forwardedToPeer} · Delivered {dashboardData.dtnTelemetry.deliveredToGateway} · Expired/Failed {dashboardData.dtnTelemetry.expired + dashboardData.dtnTelemetry.failed}
                  </span>
                )}
                {dashboardData.trustSummary && (
                  <span className="security-chip">
                    Trust: {dashboardData.trustSummary.mode} · Decrypt Ready: {dashboardData.trustSummary.localGatewayDecryptionReady ? "Yes" : "No"}
                  </span>
                )}
              </div>
            )}
          </div>

          {dashboardData ? (
            dashboardData.networkNodes.length > 0 ? (
              <ul className="nodes-list" aria-label="Network nodes">
                {dashboardData.networkNodes.map((node) => (
                  <li className="node-card" key={node.id}>
                    <h4>{node.name}</h4>
                    <div className="node-card-details">
                      <div className="node-id">
                        <span className="node-field-label">Node ID</span>
                        <span className="node-field-value">{node.id}</span>
                      </div>
                      {node.transport && (
                        <div className="node-id">
                          <span className="node-field-label">Transport</span>
                          <span className="node-field-value">
                            {node.transport}{node.rssiDbm !== undefined ? ` (${node.rssiDbm} dBm)` : ""}
                          </span>
                        </div>
                      )}
                      <div className="node-status-row">
                        <span className="node-field-label">Status</span>
                        <span
                          className={`node-status ${node.status.toLowerCase()}`}
                        >
                          {node.status}
                        </span>
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <div className="nodes-empty">
                <strong>No network nodes available</strong>
                <p>
                  Node records will appear here when supplied by the RESQNET
                  data source.
                </p>
              </div>
            )
          ) : (
            <div className="nodes-empty">
              <strong>
                {loadError
                  ? "Network node data unavailable"
                  : "Loading network node data…"}
              </strong>
            </div>
          )}
          {!dashboardData && (
            <p className="visually-hidden" role="status" aria-atomic="true">
              {loadError
                ? "Network node data unavailable"
                : "Loading network node data…"}
            </p>
          )}
        </section>

        <section className="content-grid">
          <article
            className="panel alerts-panel"
            id="alerts"
            aria-labelledby="alerts-title"
          >
            <div className="panel-heading">
              <div>
                <span className="eyebrow">INCIDENT MANAGEMENT</span>
                <h3 id="alerts-title">Incoming SOS alerts</h3>
              </div>
              {dashboardData?.source === "demo" && (
                <span className="demo-badge">DEMO DATA</span>
              )}
            </div>

            <div className="filter-row">
              <label htmlFor="priority-filter">Filter by priority</label>
              <select
                id="priority-filter"
                value={filter}
                onChange={(event) => {
                  const value = event.target.value;
                  setFilter(
                    value === "Critical" ||
                      value === "High" ||
                      value === "Medium"
                      ? value
                      : "All",
                  );
                }}
              >
                <option value="All">All priorities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
              </select>
            </div>

            <ul className="alert-list">
              {visibleAlerts.map((alert) => (
                <li className="alert-row" key={alert.id}>
                  <span className="alert-marker" aria-hidden="true">!</span>
                  <div className="alert-details">
                    <strong>{alert.type}</strong>
                    {alert.description && (
                      <p className="alert-description">{alert.description}</p>
                    )}
                    <div className="alert-metadata">
                      <span className="alert-id">{alert.id}</span>
                      <span className="alert-location">{alert.location}</span>
                      {alert.batteryLevelPercent !== undefined && (
                        <span className="alert-battery">
                          Battery {alert.batteryLevelPercent}%
                        </span>
                      )}
                    </div>
                    <span className="alert-time">{alert.time}</span>
                    {alert.securityMetadata && (
                      <div
                        className="security-breakdown"
                        aria-label={`Security state for ${alert.id}`}
                      >
                        {alert.securityMetadata.signatureState && (
                          <span className="security-chip">
                            {alert.securityMetadata.signatureState}
                          </span>
                        )}
                        {alert.securityMetadata.senderAuthorizationState && (
                          <span className="security-chip">
                            {alert.securityMetadata.senderAuthorizationState}
                          </span>
                        )}
                        {alert.securityMetadata.payloadState && (
                          <span className="security-chip">
                            {alert.securityMetadata.payloadState}
                          </span>
                        )}
                        {alert.securityMetadata.replayState && (
                          <span className="security-chip">
                            {alert.securityMetadata.replayState}
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                  <div className="alert-actions">
                    <span className={`priority ${alert.priority.toLowerCase()}`}>
                      {alert.priority}
                    </span>
                    {alert.verificationStatus && (
                      <span
                        className={`verification ${alert.verificationStatus.toLowerCase()}`}
                      >
                        {alert.verificationStatus}
                      </span>
                    )}
                    {alert.deliveryState && (
                      <span className="delivery-badge">
                        {alert.deliveryState}
                      </span>
                    )}
                    {dashboardData?.source === "backend" && alert.acknowledgedAt && (
                      <span className="ack-badge">
                        Acknowledged · {alert.acknowledgedBy ?? "Dispatcher"}
                      </span>
                    )}
                    {dashboardData?.source === "backend" &&
                      !alert.acknowledgedAt &&
                      (runtimeGatewayUrl || dashboardDataSource.acknowledgeAlert) && (
                        <button
                          className="acknowledge-button live-ack-button"
                          type="button"
                          disabled={acknowledgingId === alert.id}
                          aria-label={`Acknowledge SOS alert ${alert.id}`}
                          onClick={() => void handleAcknowledgeLiveAlert(alert.id)}
                        >
                          {acknowledgingId === alert.id ? "Acknowledging…" : "Acknowledge SOS"}
                        </button>
                      )}
                    {dashboardData?.source === "demo" && (
                      <button
                        className="acknowledge-button"
                        aria-label={`Dismiss demo alert ${alert.id}: ${alert.type}`}
                        onClick={() => dismissDemoAlert(alert.id, alert.type)}
                      >
                        Dismiss demo
                      </button>
                    )}
                  </div>
                </li>
              ))}

              {loadError && <li className="empty-state">{loadError}</li>}
              {!dashboardData && !loadError && (
                <li className="empty-state">Loading dashboard data…</li>
              )}
              {dashboardData && visibleAlerts.length === 0 && (
                <li className="empty-state">No alerts match this filter.</li>
              )}
            </ul>

            <p className="visually-hidden" role="status" aria-atomic="true">
              {dismissedAlertMessage}
            </p>
            {ackFeedback && (
              <p className="ack-feedback" role="status" aria-live="polite">
                {ackFeedback}
              </p>
            )}

            {dashboardData?.source === "demo" && (
              <p className="demo-notice">
                These are illustrative records, not real emergency reports.
                Dismissing one only changes this temporary screen.
              </p>
            )}
          </article>

          <article
            className="panel map-panel"
            id="map"
            aria-labelledby="map-title"
          >
            <div className="panel-heading">
              <div>
                <span className="eyebrow">GEOGRAPHIC OVERVIEW</span>
                <h3 id="map-title">Incident map</h3>
              </div>
            </div>
            {liveLocatedAlerts.length > 0 ? (
              <div className="live-map-container">
                <svg
                  className="live-coordinate-svg"
                  viewBox="0 0 360 180"
                  role="img"
                  aria-label="Verified incident coordinates plot"
                >
                  <rect width="360" height="180" rx="10" fill="#eef3ee" />
                  <line x1="0" y1="90" x2="360" y2="90" stroke="#cdd8cf" strokeDasharray="4 4" />
                  <line x1="180" y1="0" x2="180" y2="180" stroke="#cdd8cf" strokeDasharray="4 4" />
                  {plottedCoordinates.map((point) => (
                    <g key={point.id}>
                      <circle cx={point.x} cy={point.y} r="7" fill="#c9363f" />
                      <text x={point.x + 11} y={point.y + 4} fontSize="11" fill="#202a24">
                        {point.id}
                      </text>
                    </g>
                  ))}
                </svg>
                <ul className="live-coordinates-list" aria-label="Live incident coordinates">
                  {liveLocatedAlerts.map((alert) => (
                    <li key={alert.id}>
                      <strong>{alert.id}</strong> ({alert.type}):{" "}
                      {alert.locationDetails!.latitude!.toFixed(4)},{" "}
                      {alert.locationDetails!.longitude!.toFixed(4)}
                      {alert.locationDetails!.accuracyMeters !== undefined
                        ? ` (±${Math.round(alert.locationDetails!.accuracyMeters)}m)`
                        : ""}
                    </li>
                  ))}
                </ul>
              </div>
            ) : (
              <div className="map-placeholder">
                <span className="map-cross" aria-hidden="true">⌖</span>
                <strong>Map integration pending</strong>
                <p>
                  This map area is a placeholder. Real incident locations are
                  not currently available.
                </p>
                <span className="map-caption">NO LIVE LOCATIONS</span>
              </div>
            )}
          </article>
        </section>

        <section
          className="panel security-panel"
          id="security"
          aria-labelledby="security-title"
        >
          <div className="panel-heading">
            <div>
              <span className="eyebrow">TRUST & VERIFICATION</span>
              <h3 id="security-title">Security event monitoring</h3>
            </div>
            <span
              className={`waiting-badge security-status-badge security-status-badge--${securityBadgeState}`}
            >
              {dashboardData?.source === "demo"
                ? `Demo data · ${securityFeedStatus}`
                : securityFeedStatus}
            </span>
          </div>

          {dashboardData?.securityEvents.length ? (
            <ul className="security-event-list">
              {dashboardData.securityEvents.map((event) => (
                <li key={event.id}>
                  <div>
                    <strong>{event.description}</strong>
                    {(event.severity || event.eventType || event.reasonCode || event.messageId) && (
                      <div className="security-breakdown">
                        {event.severity && (
                          <span className="security-chip">{event.severity}</span>
                        )}
                        {event.eventType && (
                          <span className="security-chip">{event.eventType}</span>
                        )}
                        {event.reasonCode && (
                          <span className="security-chip">{event.reasonCode}</span>
                        )}
                        {event.messageId && (
                          <span className="security-chip">msg:{event.messageId}</span>
                        )}
                      </div>
                    )}
                  </div>
                  <time>{event.time}</time>
                </li>
              ))}
            </ul>
          ) : (
            <div className={`security-empty security-empty--${securityEmptyState.variant}`}>
              <span className="security-icon" aria-hidden="true">
                {securityEmptyState.icon}
              </span>
              <div>
                <strong>{securityEmptyState.title}</strong>
                <p>{securityEmptyState.detail}</p>
              </div>
            </div>
          )}
          <p className="visually-hidden" role="status" aria-atomic="true">
            {securityAnnouncement}
          </p>
        </section>

        <footer className="footer">
          <span>RESQNET · Command & Control</span>
          <span>Prototype UI · Local development</span>
        </footer>
      </main>
    </div>
  );
}

export default App;
