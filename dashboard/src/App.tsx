import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import L from "leaflet";
import { MapContainer, Marker, Popup, TileLayer, useMap } from "react-leaflet";
import "leaflet/dist/leaflet.css";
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
import type { AlertPriority, DashboardData, SosAlert } from "./types/dashboard";
import {
  buildOpenStreetMapUrl,
  formatCoordinatePair,
  hasValidGpsCoordinates,
  type ValidGpsLocation,
} from "./utils/coordinates";

function readInitialGatewayUrl(): string | null {
  if (typeof window !== "undefined") {
    const param = new URLSearchParams(window.location.search).get("gateway");
    if (param?.trim()) {
      try { return normalizeValidatedGatewayUrl(param); }
      catch { return param.trim(); }
    }
    const stored = readStoredGatewayUrl();
    if (stored) return stored;
  }
  return readConfiguredEnvApiBaseUrl();
}

type LocatedAlert = SosAlert & { locationDetails: ValidGpsLocation };

function MapController({
  located,
  selectedId,
}: {
  located: LocatedAlert[];
  selectedId: string | null;
}) {
  const map = useMap();
  const lastBoundsSignatureRef = useRef<string>("");
  const lastFocusedKeyRef = useRef<string | null>(null);

  useEffect(() => {
    map.invalidateSize();
    const handleResize = () => map.invalidateSize();
    window.addEventListener("resize", handleResize);
    return () => window.removeEventListener("resize", handleResize);
  }, [map]);

  useEffect(() => {
    const boundsSignature = located
      .map((a) => `${a.id}:${a.locationDetails.latitude},${a.locationDetails.longitude}`)
      .join("|");
    const selectedMarker = selectedId
      ? located.find((a) => a.id === selectedId) ?? null
      : null;

    if (selectedMarker) {
      const focusKey = `${selectedMarker.id}:${selectedMarker.locationDetails.latitude},${selectedMarker.locationDetails.longitude}`;
      if (lastFocusedKeyRef.current !== focusKey) {
        map.setView(
          [selectedMarker.locationDetails.latitude, selectedMarker.locationDetails.longitude],
          Math.max(map.getZoom(), 15),
          { animate: false },
        );
        lastFocusedKeyRef.current = focusKey;
      }
      lastBoundsSignatureRef.current = boundsSignature;
      return;
    }

    const selectionCleared = lastFocusedKeyRef.current !== null;
    lastFocusedKeyRef.current = null;
    if (boundsSignature !== lastBoundsSignatureRef.current || selectionCleared) {
      if (located.length > 1) {
        const bounds = L.latLngBounds(
          located.map((a) => [a.locationDetails.latitude, a.locationDetails.longitude] as [number, number]),
        );
        map.fitBounds(bounds, { padding: [36, 36], maxZoom: 14, animate: false });
      } else if (located.length === 1) {
        map.setView(
          [located[0].locationDetails.latitude, located[0].locationDetails.longitude],
          14,
          { animate: false },
        );
      }
      lastBoundsSignatureRef.current = boundsSignature;
    }
  }, [map, located, selectedId]);

  return null;
}

function IncidentMapMarker({
  alert,
  selected,
  onSelect,
}: {
  alert: LocatedAlert;
  selected: boolean;
  onSelect: (id: string) => void;
}) {
  const markerRef = useRef<L.Marker | null>(null);

  useEffect(() => {
    if (selected && markerRef.current) {
      markerRef.current.openPopup();
    }
  }, [selected]);

  const icon = useMemo(
    () =>
      L.divIcon({
        className: "incident-marker-wrap",
        html: `<div class="incident-marker incident-marker--${alert.priority.toLowerCase()} ${selected ? "is-selected" : ""}"><span>!</span></div>`,
        iconSize: [34, 42],
        iconAnchor: [17, 36],
        popupAnchor: [0, -34],
      }),
    [alert.priority, selected],
  );

  return (
    <Marker
      ref={markerRef}
      position={[alert.locationDetails.latitude, alert.locationDetails.longitude]}
      icon={icon}
      title={`${alert.incidentId ?? alert.id}: ${alert.type} (${alert.priority})`}
      eventHandlers={{ click: () => onSelect(alert.id) }}
    >
      <Popup autoPan={false}>
        <div className="map-popup">
          <strong>{alert.type}</strong>
          <div>{`Incident ID: ${alert.incidentId ?? alert.id}`}</div>
          <div>{`Description: ${alert.description ?? "Not available"}`}</div>
          <div>{`Priority: ${alert.priority}`}</div>
        </div>
      </Popup>
    </Marker>
  );
}

function IncidentMap({ alerts, selectedId, onSelect }: {
  alerts: LocatedAlert[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  const center: [number, number] = alerts.length
    ? [alerts[0].locationDetails.latitude, alerts[0].locationDetails.longitude]
    : [12.9141, 74.8560];

  if (!alerts.length) {
    return null;
  }

  return (
    <MapContainer center={center} zoom={13} zoomControl scrollWheelZoom className="incident-map">
      <TileLayer
        attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
        url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
      />
      <MapController located={alerts} selectedId={selectedId} />
      {alerts.map((alert) => (
        <IncidentMapMarker
          key={alert.id}
          alert={alert}
          selected={alert.id === selectedId}
          onSelect={onSelect}
        />
      ))}
    </MapContainer>
  );
}

function App() {
  const [runtimeGatewayUrl, setRuntimeGatewayUrl] = useState<string | null>(readInitialGatewayUrl);
  const [gatewayUrlInput, setGatewayUrlInput] = useState(readInitialGatewayUrl() ?? "");
  const [dashboardData, setDashboardData] = useState<DashboardData | null>(null);
  const [alerts, setAlerts] = useState<DashboardData["alerts"]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [filter, setFilter] = useState<AlertPriority | "All">("All");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [acknowledgingId, setAcknowledgingId] = useState<string | null>(null);
  const [ackFeedback, setAckFeedback] = useState<string | null>(null);
  const [copyFeedback, setCopyFeedback] = useState<{ alertId: string; message: string } | null>(null);
  const [dismissedAlertMessage, setDismissedAlertMessage] = useState("");
  const [refreshTick, setRefreshTick] = useState(0);

  const handleSelectAlert = useCallback((id: string) => {
    setSelectedId(id);
    setCopyFeedback(null);
    setAckFeedback(null);
  }, []);

  const resolveActiveSource = useCallback(
    () => runtimeGatewayUrl ? createHttpDashboardDataSource(runtimeGatewayUrl) : dashboardDataSource,
    [runtimeGatewayUrl],
  );

  const triggerLoad = useCallback(async () => {
    try {
      const data = await resolveActiveSource().getDashboardData();
      setDashboardData(data);
      setAlerts(data.alerts);
      setSelectedId((current) => current && data.alerts.some((a) => a.id === current) ? current : null);
      setLoadError(null);
    } catch (error) {
      setDashboardData(null);
      setAlerts([]);
      setSelectedId(null);
      setLoadError(error instanceof Error ? error.message : "Unable to load dashboard data.");
    }
  }, [resolveActiveSource]);

  useEffect(() => {
    let cancelled = false;
    const runFetch = async () => {
      try {
        const source = runtimeGatewayUrl
          ? createHttpDashboardDataSource(runtimeGatewayUrl)
          : dashboardDataSource;
        const data = await source.getDashboardData();
        if (!cancelled) {
          setDashboardData(data);
          setAlerts(data.alerts);
          setSelectedId((current) => current && data.alerts.some((a) => a.id === current) ? current : null);
          setLoadError(null);
        }
      } catch (error) {
        if (!cancelled) {
          setDashboardData(null);
          setAlerts([]);
          setLoadError(error instanceof Error ? error.message : "Unable to load dashboard data.");
        }
      }
    };
    void runFetch();
    const shouldPoll = Boolean(runtimeGatewayUrl || readConfiguredEnvApiBaseUrl());
    if (!shouldPoll) return () => { cancelled = true; };
    const timer = window.setInterval(() => void runFetch(), readConfiguredPollIntervalMs());
    return () => { cancelled = true; window.clearInterval(timer); };
  }, [runtimeGatewayUrl, refreshTick]);

  function handleConnectGateway(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = gatewayUrlInput.trim();
    if (!trimmed) { setLoadError("Enter a valid http:// or https:// RESQNET Gateway URL."); return; }
    try {
      createHttpDashboardDataSource(trimmed);
      const normalized = normalizeValidatedGatewayUrl(trimmed) ?? trimmed;
      writeStoredGatewayUrl(normalized);
      setRuntimeGatewayUrl(normalized);
      setGatewayUrlInput(normalized);
      setDashboardData(null);
      setAlerts([]);
      setLoadError(null);
      setRefreshTick((v) => v + 1);
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : "Invalid Gateway URL.");
    }
  }

  function handleDisconnectToDemo() {
    writeStoredGatewayUrl(null);
    const envUrl = readConfiguredEnvApiBaseUrl();
    setRuntimeGatewayUrl(envUrl);
    setGatewayUrlInput(envUrl ?? "");
    setDashboardData(null);
    setAlerts([]);
    setSelectedId(null);
    setLoadError(null);
    setRefreshTick((v) => v + 1);
  }

  async function handleAcknowledge(id: string) {
    const source = resolveActiveSource();
    if (!source.acknowledgeAlert) {
      setAckFeedback("This data source does not support server-side acknowledgement.");
      return;
    }
    setAcknowledgingId(id);
    setAckFeedback(null);
    try {
      const result = await source.acknowledgeAlert(id);
      setAckFeedback(`Acknowledged ${result.messageId} · ${result.acknowledgedAt}`);
      await triggerLoad();
    } catch (error) {
      setAckFeedback(error instanceof Error ? error.message : "Acknowledgement failed.");
    } finally {
      setAcknowledgingId(null);
    }
  }

  function dismissDemoAlert(id: string, type: string) {
    setAlerts((current) => current.filter((a) => a.id !== id));
    setSelectedId((current) => (current === id ? null : current));
    setDismissedAlertMessage(`Demo alert ${id} (${type}) was dismissed from this temporary view.`);
  }

  async function handleCopyCoordinates(alertId: string, coords: string | null) {
    if (!coords) return;
    if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(coords);
        setCopyFeedback({ alertId, message: `Copied coordinates: ${coords}` });
      } catch {
        setCopyFeedback({ alertId, message: "Unable to copy coordinates to clipboard." });
      }
    } else {
      setCopyFeedback({ alertId, message: "Clipboard API is unavailable in this browser." });
    }
  }

  function handleOpenOpenStreetMap(url: string | null) {
    if (!url || typeof window === "undefined") return;
    window.open(url, "_blank", "noopener,noreferrer");
  }

  const visibleAlerts = useMemo(() =>
    filter === "All" ? alerts : alerts.filter((a) => a.priority === filter), [alerts, filter]);
  const selectedAlert = alerts.find((a) => a.id === selectedId) ?? null;
  const selectedValidLocation = selectedAlert && hasValidGpsCoordinates(selectedAlert.locationDetails)
    ? selectedAlert.locationDetails
    : null;
  const selectedOsmUrl = selectedAlert ? buildOpenStreetMapUrl(selectedAlert.locationDetails) : null;
  const selectedCoordsCopyValue = selectedValidLocation
    ? formatCoordinatePair(selectedValidLocation)
    : null;
  const selectedLocationDisplay = selectedAlert &&
    selectedAlert.location.trim().length > 0 &&
    selectedAlert.location.trim().toLowerCase() !== "location unavailable"
    ? selectedAlert.location
    : "Not available";
  const locatedAlerts = useMemo(
    () =>
      (dashboardData?.source === "backend" ? alerts : []).filter(
        (a): a is LocatedAlert => hasValidGpsCoordinates(a.locationDetails),
      ),
    [alerts, dashboardData?.source],
  );
  const locatedCount = locatedAlerts.length;
  const criticalCount = alerts.filter((a) => a.priority === "Critical").length;
  const onlineNodes = dashboardData?.networkNodes.filter((n) => n.status === "Online").length ?? 0;
  const suppliedGatewayStatus = dashboardData?.gatewayStatus ?? null;
  const sourceLabel = dashboardData?.source === "demo" ? "DEMO ENVIRONMENT" : "GATEWAY OPERATIONS";

  const sidebarModeLabel = dashboardData?.source === "backend"
    ? suppliedGatewayStatus
      ? `Live Gateway · ${suppliedGatewayStatus.connectionState}`
      : "Live Gateway · Status pending"
    : dashboardData?.source === "demo"
    ? "Demo mode · Not connected"
    : loadError
    ? "Gateway unavailable"
    : "Connecting…";

  const securityBadgeText = loadError
    ? "Feed unavailable"
    : !dashboardData
    ? "Checking feed"
    : dashboardData.source === "demo"
    ? "Demo data · Feed not connected"
    : dashboardData.securityFeedStatus === "connected"
    ? "Feed connected"
    : dashboardData.securityFeedStatus === "not-connected"
    ? "Feed not connected"
    : "Feed status unknown";

  const securityEmptyConfig = loadError
    ? {
        variant: "error",
        icon: "!",
        title: "Security event data unavailable",
        detail: "Live security telemetry could not be loaded from the RESQNET gateway.",
      }
    : !dashboardData
    ? {
        variant: "loading",
        icon: "…",
        title: "Checking security feed",
        detail: "Waiting for initial security telemetry from the configured data source.",
      }
    : dashboardData.source === "demo"
    ? {
        variant: "demo",
        icon: "⬡",
        title: "Demo data; no live security feed connected",
        detail: "Illustrative demo data contains no live security events.",
      }
    : dashboardData.securityFeedStatus === "connected"
    ? {
        variant: "connected",
        icon: "✓",
        title: "Security feed connected; no events reported",
        detail: "Integrity and signature checks are active with zero security events reported.",
      }
    : dashboardData.securityFeedStatus === "not-connected"
    ? {
        variant: "not-connected",
        icon: "!",
        title: "Security feed not connected",
        detail: "Connect a live RESQNET gateway to monitor security verification events.",
      }
    : {
        variant: "unknown",
        icon: "?",
        title: "Security feed status unknown",
        detail: "Security feed state was not supplied by the active data source.",
      };

  const securityAnnouncement = loadError
    ? "Feed unavailable. Security event data unavailable."
    : !dashboardData
    ? "Checking feed. Security event status is loading."
    : dashboardData.securityEvents.length > 0
    ? `${dashboardData.securityEvents.length} security events supplied`
    : dashboardData.source === "demo"
    ? "Demo data · Feed not connected. Demo data; no live security feed connected."
    : dashboardData.securityFeedStatus === "connected"
    ? "Feed connected. Security feed connected; no events reported."
    : dashboardData.securityFeedStatus === "not-connected"
    ? "Feed not connected. Security feed not connected."
    : "Feed status unknown. Security feed status unknown.";

  const coordinateBounds = useMemo(() => {
    if (!locatedAlerts.length) return null;
    const lats = locatedAlerts.map((a) => a.locationDetails!.latitude!);
    const lons = locatedAlerts.map((a) => a.locationDetails!.longitude!);
    const minLat = Math.min(...lats);
    const maxLat = Math.max(...lats);
    const minLon = Math.min(...lons);
    const maxLon = Math.max(...lons);
    return {
      minLat,
      maxLat,
      minLon,
      maxLon,
      latSpan: Math.max(maxLat - minLat, 0.01),
      lonSpan: Math.max(maxLon - minLon, 0.01),
    };
  }, [locatedAlerts]);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#overview">
          <span className="brand-mark">R</span>
          <span><strong>RESQNET</strong><small>EMERGENCY NETWORK</small></span>
        </a>
        <div className="side-section-label">COMMAND CENTER</div>
        <nav className="navigation">
          <a className="nav-link active" href="#overview" aria-label="Overview"><span aria-hidden="true">▦</span> Operations overview</a>
          <a className="nav-link" href="#alerts" aria-label="SOS Alerts"><span aria-hidden="true">⚠</span> SOS incident queue</a>
          <a className="nav-link" href="#nodes" aria-label="Network Nodes"><span aria-hidden="true">◉</span> Network & DTN</a>
          <a className="nav-link" href="#map" aria-label="Incident Map"><span aria-hidden="true">⌖</span> Incident map</a>
          <a className="nav-link" href="#security" aria-label="Security Events"><span aria-hidden="true">⬡</span> Security monitoring</a>
        </nav>
        <div className="sidebar-bottom">
          <span className={`pulse-dot ${dashboardData?.source === "backend" ? "is-live" : ""}`} />
          <div><strong>{sidebarModeLabel}</strong>
            <small>{dashboardData?.source === "demo" ? "Illustrative data only" : runtimeGatewayUrl ?? "No live gateway URL"}</small>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar" id="overview">
          <div>
            <div className="eyebrow">RESQNET <span>/</span> OPERATIONS</div>
            <h1>Emergency Command Center</h1>
            <p className="topbar-subtitle">Monitor emergency reports, field connectivity and message security.</p>
          </div>
          <div className="topbar-right">
            <span className={`environment-pill ${dashboardData?.source === "backend" ? "live" : ""}`}>
              <i /> {sourceLabel}
            </span>
            <form className="gateway-form" onSubmit={handleConnectGateway}>
              <input aria-label="Gateway API URL" value={gatewayUrlInput}
                onChange={(e) => setGatewayUrlInput(e.target.value)}
                placeholder="http://127.0.0.1:8080" />
              <button className="button button-dark" type="submit">Connect Gateway</button>
              {runtimeGatewayUrl && <>
                <button className="button button-light" type="button" onClick={() => void triggerLoad()}>Refresh</button>
                <button className="button button-light" type="button" onClick={handleDisconnectToDemo}>Use Demo Data</button>
              </>}
            </form>
          </div>
        </header>

        {loadError && <div className="error-banner" role="alert"><strong>Backend connection issue</strong><span>Live gateway telemetry could not be retrieved; inspect status panels below.</span></div>}

        <section className="hero-strip">
          <div><span className="hero-kicker">OFFLINE-FIRST EMERGENCY RESPONSE</span>
            <h2>Every second. Every signal. Every life.</h2>
            <p>One operational view for SOS intake, mesh readiness, delivery status and security verification.</p>
          </div>
          <div className="hero-emblem">R</div>
        </section>

        <section className="stat-grid" aria-label="Operations summary">
          <article className="stat-card stat-alert"><div className="stat-top"><span>SOS ALERTS</span><b>01</b></div>
            <strong>{alerts.length.toString().padStart(2, "0")}</strong><small>{`Critical ${criticalCount} · GPS ${locatedCount}`}</small></article>
          <article className="stat-card"><div className="stat-top"><span>NETWORK NODES</span><b>02</b></div>
            <strong>{dashboardData?.networkNodes.length || "—"}</strong><small>{dashboardData ? `${onlineNodes} active · ${dashboardData.networkNodes.length} supplied` : "Awaiting node data"}</small></article>
          <article className="stat-card" aria-labelledby="gateway-status-label"><div className="stat-top"><span id="gateway-status-label">GATEWAY STATUS</span><b>◉</b></div>
            <strong>{suppliedGatewayStatus?.connectionState ?? "—"}</strong><small>{suppliedGatewayStatus?.detail ?? "Awaiting gateway data"}</small></article>
          <article className="stat-card"><div className="stat-top"><span>SECURITY EVENTS</span><b>⬡</b></div>
            <strong>{dashboardData ? dashboardData.securityEvents.length : "—"}</strong><small>{dashboardData?.securityEvents.length ? "Security event records supplied" : "Awaiting security event data"}</small></article>
        </section>

        <section className="workspace-grid">
          <article className="panel queue-panel" id="alerts" aria-label="Incoming SOS alerts">
            <div className="panel-title-row">
              <div><span className="eyebrow">LIVE INTAKE</span><h2>Incoming SOS alerts</h2>
                <p>Incoming emergency reports from the connected data source.</p></div>
              <span className={`source-tag ${dashboardData?.source === "demo" ? "demo" : "connected"}`}>
                {dashboardData?.source === "demo" ? "DEMO RECORDS" : "SOURCE RECORDS"}
              </span>
            </div>
            <div className="queue-toolbar">
              <span>{visibleAlerts.length} incident{visibleAlerts.length === 1 ? "" : "s"}</span>
              <div className="filter-control">
                <label htmlFor="priority-filter">Filter by priority</label>
                <select id="priority-filter" value={filter}
                  onChange={(e) => setFilter(e.target.value as AlertPriority | "All")}>
                  <option value="All">All priorities</option><option value="Critical">Critical</option>
                  <option value="High">High</option><option value="Medium">Medium</option>
                </select>
              </div>
            </div>
            <ul className="incident-list alert-list">
              {visibleAlerts.map((alert) => {
                const securityTags = alert.securityMetadata
                  ? Object.values(alert.securityMetadata).filter((v): v is string => typeof v === "string" && v.length > 0)
                  : [];
                return (
                  <li key={alert.id}
                    className={`incident-item alert-row ${selectedId === alert.id ? "selected" : ""}`}>
                    <button
                      type="button"
                      className="incident-row-trigger"
                      aria-pressed={selectedId === alert.id}
                      onClick={() => handleSelectAlert(alert.id)}
                    >
                      <span className={`incident-priority-icon ${alert.priority.toLowerCase()}`} aria-hidden="true">!</span>
                      <span className="incident-main">
                        <span className="incident-heading">
                          <strong>{alert.type}</strong>
                          <em className={`priority-label ${alert.priority.toLowerCase()}`}>{alert.priority}</em>
                        </span>
                        <span className="incident-id">
                          <span>{alert.id}</span>
                          {alert.incidentId ? <span>{` · ${alert.incidentId}`}</span> : null}
                        </span>
                        <span className="incident-location">
                          <span aria-hidden="true">⌖ </span>
                          <span>{alert.location}</span>
                        </span>
                        <span className="incident-time">{alert.time}</span>
                        {alert.description && <span className="incident-description">{alert.description}</span>}
                        <span className="incident-tags">
                          {alert.verificationStatus && <i className={alert.verificationStatus.toLowerCase()}>{alert.verificationStatus}</i>}
                          {alert.deliveryState && <i>{alert.deliveryState}</i>}
                          {alert.batteryLevelPercent !== undefined && <i>{`Battery ${alert.batteryLevelPercent}%`}</i>}
                          {alert.acknowledgedAt && <span className="ack-badge">{`Acknowledged · ${alert.acknowledgedBy ?? "Dispatcher"}`}</span>}
                        </span>
                        {securityTags.length > 0 && (
                          <span className="security-breakdown">
                            {securityTags.map((tag, idx) => <span className="security-chip" key={`${tag}-${idx}`}>{tag}</span>)}
                          </span>
                        )}
                      </span>
                    </button>
                    <div className="incident-actions">
                      {dashboardData?.source === "demo" && (
                        <button type="button" className="button button-light acknowledge-button"
                          aria-label={`Dismiss demo alert ${alert.id}: ${alert.type}`}
                          onClick={() => dismissDemoAlert(alert.id, alert.type)}>
                          Dismiss demo
                        </button>
                      )}
                      {dashboardData?.source === "backend" && !alert.acknowledgedAt &&
                        (runtimeGatewayUrl || dashboardDataSource.acknowledgeAlert) && (
                        <button type="button" className="button button-primary acknowledge-button"
                          aria-label={`Acknowledge SOS alert ${alert.id}`}
                          disabled={acknowledgingId === alert.id}
                          onClick={() => void handleAcknowledge(alert.id)}>
                          {acknowledgingId === alert.id ? "Acknowledging…" : "Acknowledge SOS"}
                        </button>
                      )}
                    </div>
                  </li>
                );
              })}
              {loadError && <li className="empty-state">{loadError}</li>}
              {!dashboardData && !loadError && <li className="empty-state">Loading dashboard data…</li>}
              {dashboardData && visibleAlerts.length === 0 && <li className="empty-state">No alerts match this filter.</li>}
            </ul>
            {dashboardData?.source === "demo" && <p className="demo-disclaimer">Demo data only — these are illustrative records, not real emergency reports. Dismissal affects this temporary view only.</p>}
          </article>

          <section className="panel detail-panel" aria-labelledby="detail-panel-title">
            <div className="panel-title-row"><div><span className="eyebrow">DISPATCH WORKSPACE</span><h2 id="detail-panel-title">Incident details</h2></div>
              {selectedAlert && <span className={`priority-label ${selectedAlert.priority.toLowerCase()}`}>{selectedAlert.priority}</span>}
            </div>
            {selectedAlert ? <>
              <div className="detail-incident-type"><span className={`detail-symbol ${selectedAlert.priority.toLowerCase()}`}>!</span>
                <div><h3>{selectedAlert.type}</h3><small>{selectedAlert.id}</small></div></div>
              <div className="detail-description-block">
                <small className="detail-field-label">EMERGENCY DESCRIPTION</small>
                <p className="detail-description">{selectedAlert.description ?? "Not available"}</p>
              </div>
              <div className="detail-fields">
                <div><small>INCIDENT ID</small><strong>{selectedAlert.incidentId ?? selectedAlert.id}</strong></div>
                <div><small>PRIORITY</small><strong>{selectedAlert.priority}</strong></div>
                <div><small>GPS LATITUDE</small><strong>{selectedValidLocation ? selectedValidLocation.latitude.toFixed(6) : "Not available"}</strong></div>
                <div><small>GPS LONGITUDE</small><strong>{selectedValidLocation ? selectedValidLocation.longitude.toFixed(6) : "Not available"}</strong></div>
                <div><small>LOCATION / ADDRESS</small><strong>{selectedLocationDisplay}</strong></div>
                <div><small>RECEIVED TIMESTAMP</small><strong>{selectedAlert.time || "Not available"}</strong></div>
                <div><small>DELIVERY STATUS</small><strong>{selectedAlert.deliveryState ?? "Not available"}</strong></div>
                <div><small>SENDER / DEVICE IDENTIFIER</small><strong>{selectedAlert.senderDeviceId ?? "Not available"}</strong></div>
                <div><small>BATTERY LEVEL</small><strong>{selectedAlert.batteryLevelPercent !== undefined ? `${selectedAlert.batteryLevelPercent}%` : "Not available"}</strong></div>
                <div><small>SECURITY VERIFICATION</small><strong>{selectedAlert.verificationStatus ?? "Not available"}</strong></div>
              </div>
              <div className="coordinate-box">
                <span>GPS COORDINATES</span>
                <strong>
                  {selectedValidLocation
                    ? `${selectedValidLocation.latitude.toFixed(6)}, ${selectedValidLocation.longitude.toFixed(6)}`
                    : "Not available"}
                </strong>
                {selectedValidLocation?.accuracyMeters !== undefined && (
                  <small>{`Accuracy ±${Math.round(selectedValidLocation.accuracyMeters)} m`}</small>
                )}
                <div className="coordinate-actions">
                  <button
                    type="button"
                    className="button button-light"
                    disabled={!selectedOsmUrl}
                    onClick={() => handleOpenOpenStreetMap(selectedOsmUrl)}
                  >
                    Open in OpenStreetMap
                  </button>
                  <button
                    type="button"
                    className="button button-light"
                    disabled={!selectedCoordsCopyValue}
                    onClick={() => void handleCopyCoordinates(selectedAlert.id, selectedCoordsCopyValue)}
                  >
                    Copy coordinates
                  </button>
                </div>
                {copyFeedback && copyFeedback.alertId === selectedAlert.id && (
                  <p className="coordinate-feedback" role="status">
                    {copyFeedback.message}
                  </p>
                )}
              </div>
              {selectedAlert.securityMetadata && <div className="detail-security"><strong>Message verification</strong>
                <div className="detail-chip-row">{Object.entries(selectedAlert.securityMetadata).filter(([,v]) => typeof v === "string").map(([k,v]) =>
                  <span key={k}>{k.replace(/([A-Z])/g, " $1")}: {v}</span>)}</div></div>}
              <div className="dispatcher-actions">
                {dashboardData?.source === "backend" && !selectedAlert.acknowledgedAt &&
                  (runtimeGatewayUrl || dashboardDataSource.acknowledgeAlert) &&
                  <button className="button button-primary" type="button" disabled={acknowledgingId === selectedAlert.id}
                    onClick={() => void handleAcknowledge(selectedAlert.id)}>
                    {acknowledgingId === selectedAlert.id ? "Acknowledging…" : "✓ Acknowledge incident"}
                  </button>}
                {dashboardData?.source === "backend" && selectedAlert.acknowledgedAt &&
                  <span className="acknowledged-state">✓ Acknowledged by {selectedAlert.acknowledgedBy ?? "dispatcher"}</span>}
                {dashboardData?.source === "demo" &&
                  <button className="button button-light" type="button" onClick={() => dismissDemoAlert(selectedAlert.id, selectedAlert.type)}>Dismiss demo record</button>}
                <p>Assignment, escalation and resolution controls require corresponding backend API contracts and are not enabled here.</p>
              </div>
            </> : (
              <div className="empty-message detail-empty-state">
                <strong>No incident selected</strong>
                <p>Select an incident from the SOS queue or map to inspect its full details.</p>
              </div>
            )}
            {ackFeedback && <p className="feedback-message" role="status">{ackFeedback}</p>}
          </section>
        </section>

        <article className="panel map-panel" id="map" aria-labelledby="map-title">
          <div className="panel-title-row"><div><span className="eyebrow">GEOGRAPHIC SITUATIONAL AWARENESS</span><h2 id="map-title">Incident map</h2>
            <p>OpenStreetMap · Markers appear only for valid coordinates supplied by the data source.</p></div>
            <span className="map-count">{locatedCount} MAPPED</span></div>
          {locatedAlerts.length > 0 && coordinateBounds ? (
            <div className="live-map-stack">
              <div className="map-legend" aria-label="Map marker priority legend">
                <span className="map-legend-item">
                  <i className="map-legend-swatch critical" aria-hidden="true" />
                  <span>Critical</span>
                </span>
                <span className="map-legend-item">
                  <i className="map-legend-swatch high" aria-hidden="true" />
                  <span>High</span>
                </span>
                <span className="map-legend-item">
                  <i className="map-legend-swatch medium" aria-hidden="true" />
                  <span>Medium</span>
                </span>
              </div>
              <IncidentMap alerts={locatedAlerts} selectedId={selectedId} onSelect={handleSelectAlert} />
              <div className="live-coordinate-telemetry">
                <svg className="live-coordinate-svg" viewBox="0 0 360 180" role="img" aria-label="Verified incident coordinates plot">
                  <rect x="0" y="0" width="360" height="180" rx="8" fill="#f5f8f4" stroke="#dce4db" />
                  {locatedAlerts.map((alert) => {
                    const lat = alert.locationDetails.latitude;
                    const lon = alert.locationDetails.longitude;
                    const cx = 30 + ((lon - coordinateBounds.minLon) / coordinateBounds.lonSpan) * 300;
                    const cy = 150 - ((lat - coordinateBounds.minLat) / coordinateBounds.latSpan) * 120;
                    const fill = alert.priority === "Critical" ? "#bf3036" : alert.priority === "High" ? "#d97706" : "#eab308";
                    return (
                      <g key={alert.id}>
                        <circle cx={cx} cy={cy} r="7" fill={fill} />
                        <text x={cx + 10} y={cy + 4} fontSize="10" fill="#2d3930">{alert.id}</text>
                      </g>
                    );
                  })}
                </svg>
                <ul className="live-coordinates-list">
                  {locatedAlerts.map((alert) => {
                    const lat = alert.locationDetails.latitude;
                    const lon = alert.locationDetails.longitude;
                    return (
                      <li key={alert.id}>
                        <span>{alert.id}</span>
                        <span>{alert.type}</span>
                        <code>{`${lat.toFixed(4)}, ${lon.toFixed(4)}`}</code>
                      </li>
                    );
                  })}
                </ul>
              </div>
            </div>
          ) : (
            <div className="map-empty">
              <div className="map-empty-icon" aria-hidden="true">⌖</div>
              <strong>Map integration pending</strong>
              <p>No verified incident locations available.</p>
              <small className="map-empty-subtext">This map area is a placeholder. Real incident locations are not currently available.</small>
              <span>NO LIVE LOCATIONS</span>
            </div>
          )}
          {dashboardData?.source === "demo" && <p className="map-footnote">Demo records do not contain verified GPS coordinates; no map pins are fabricated.</p>}
        </article>

        <section className="lower-grid">
          <section className="panel" id="nodes" aria-labelledby="nodes-title"><div className="panel-title-row"><div><span className="eyebrow">MESH CONNECTIVITY</span><h2 id="nodes-title">Network nodes</h2></div>
            <span className="subtle-tag">{dashboardData?.networkNodes.length ?? 0} RECORDS</span></div>
            {!dashboardData ? (
              <div className="nodes-empty">
                <strong>{loadError ? "Network node data unavailable" : "Loading network node data…"}</strong>
                <p className="visually-hidden" role="status" aria-atomic="true">
                  {loadError ? "Network node data unavailable" : "Loading network node data…"}
                </p>
              </div>
            ) : dashboardData.networkNodes.length > 0 ? (
              <ul className="node-table" aria-label="Network nodes">
                {dashboardData.networkNodes.map((node) => (
                  <li className="node-row" key={node.id}>
                    <span className={`node-state ${node.status.toLowerCase()}`} aria-hidden="true" />
                    <div>
                      <h4 className="node-title">{node.name}</h4>
                      <small>
                        <span className="node-field-value">{node.id}</span>
                        {" · "}
                        <span>
                          {node.transport ?? node.nodeType ?? "Transport not specified"}
                          {node.rssiDbm !== undefined ? ` (${node.rssiDbm} dBm)` : ""}
                        </span>
                      </small>
                    </div>
                    <b>{node.status}</b>
                  </li>
                ))}
              </ul>
            ) : (
              <div className="nodes-empty">
                <strong>No network nodes available</strong>
                <p>Node records will appear here when supplied by the RESQNET data source.</p>
              </div>
            )}
            <div className="dtn-summary"><strong>DTN QUEUE TELEMETRY</strong>
              {dashboardData?.dtnTelemetry ? <>
                <div className="dtn-grid">
                  <span>Queued offline <b>{dashboardData.dtnTelemetry.queuedOffline}</b></span>
                  <span>Transmitting <b>{dashboardData.dtnTelemetry.transmitting}</b></span>
                  <span>Forwarded <b>{dashboardData.dtnTelemetry.forwardedToPeer}</b></span>
                  <span>Delivered <b>{dashboardData.dtnTelemetry.deliveredToGateway}</b></span>
                  <span>Expired / failed <b>{dashboardData.dtnTelemetry.expired + dashboardData.dtnTelemetry.failed}</b></span>
                </div>
                <p className="dtn-summary-line">
                  {`DTN Queue: Pending ${dashboardData.dtnTelemetry.queuedOffline + dashboardData.dtnTelemetry.transmitting} · Forwarded ${dashboardData.dtnTelemetry.forwardedToPeer} · Delivered ${dashboardData.dtnTelemetry.deliveredToGateway} · Expired/Failed ${dashboardData.dtnTelemetry.expired + dashboardData.dtnTelemetry.failed}`}
                </p>
              </> : <p>DTN telemetry has not been supplied by the current data source.</p>}
            </div>
          </section>

          <section className="panel" id="security" aria-labelledby="security-title"><div className="panel-title-row"><div><span className="eyebrow">TRUST & MESSAGE INTEGRITY</span><h2 id="security-title">Security event monitoring</h2></div>
            <span className={`security-feed-state ${dashboardData?.securityFeedStatus === "connected" && !loadError ? "ok" : ""}`}>
              {securityBadgeText}</span></div>
            {dashboardData && dashboardData.securityEvents.length > 0 ? <ul className="security-list">
              {dashboardData.securityEvents.map((event) => <li className="security-row" key={event.id}>
                <span className="security-event-icon" aria-hidden="true">⬡</span><div><strong>{event.description}</strong>
                  <div className="security-chip-inline">
                    {event.severity && <span className="security-chip">{event.severity}</span>}
                    {event.eventType && <span className="security-chip">{event.eventType}</span>}
                    {event.reasonCode && <span className="security-chip">{event.reasonCode}</span>}
                    {event.messageId && <span className="security-chip">{`msg:${event.messageId}`}</span>}
                  </div></div><time>{event.time}</time>
              </li>)}
            </ul> : (
              <div className={`security-empty security-empty--${securityEmptyConfig.variant}`}>
                <span
                  className={securityEmptyConfig.variant === "connected" ? "security-icon security-icon--connected" : "security-icon"}
                  aria-hidden="true"
                >
                  {securityEmptyConfig.icon}
                </span>
                <div>
                  <strong>{securityEmptyConfig.title}</strong>
                  <p>{securityEmptyConfig.detail}</p>
                </div>
              </div>
            )}
            <p className="visually-hidden" role="status" aria-atomic="true">{securityAnnouncement}</p>
            {dashboardData?.trustSummary && <div className="trust-summary">
              <span>{`Trust: ${dashboardData.trustSummary.mode} · Decrypt Ready: ${dashboardData.trustSummary.localGatewayDecryptionReady ? "Yes" : "No"}`}</span>
            </div>}
            <div className="gateway-summary"><span>GATEWAY CONNECTION</span>
              <strong className={suppliedGatewayStatus?.connectionState === "Connected" ? "connected-text" : ""}>
                {suppliedGatewayStatus?.connectionState ?? "—"}
              </strong>
              <small>{suppliedGatewayStatus?.detail ?? "No gateway status supplied."}</small></div>
          </section>
        </section>

        <footer className="footer"><span>RESQNET · SECURITY-AWARE OFFLINE EMERGENCY COMMUNICATION</span>
          <span>{dashboardData?.source === "demo" ? "DEMO DATA" : dashboardData?.source === "backend" ? "BACKEND DATA" : "WAITING FOR DATA"}</span></footer>
        <p className="visually-hidden" role="status" aria-live="polite">{dismissedAlertMessage}</p>
      </main>
    </div>
  );
}

export default App;
