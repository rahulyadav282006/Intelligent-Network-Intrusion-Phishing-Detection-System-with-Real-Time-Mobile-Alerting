import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Chart, registerables } from "chart.js";
import "./App.css";

Chart.register(...registerables);

const API_BASE = "http://127.0.0.1:8000";

function getPredictionBadge(label) {
  if (label === "Normal" || label === "Safe") return "badge badge-green";
  if (label === "DDoS" || label === "Phishing") return "badge badge-red";
  if (label === "Port Scan") return "badge badge-amber";
  if (label === "Brute Force") return "badge badge-purple";
  return "badge badge-gray";
}

function getAlertBadge(status) {
  if (status === "SENT") return "badge badge-green";
  if (status === "THROTTLED") return "badge badge-amber";
  if (status === "FAILED") return "badge badge-red";
  return "badge badge-gray";
}

export default function App() {
  const [dashboard, setDashboard] = useState(null);
  const [apiError, setApiError] = useState("");
  const [urlInput, setUrlInput] = useState("");
  const [scanResult, setScanResult] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [activeTab, setActiveTab] = useState("intrusions");

  const waveCanvasRef = useRef(null);
  const waveChartRef = useRef(null);
  const donutCanvasRef = useRef(null);
  const donutChartRef = useRef(null);

  const fetchDashboard = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/dashboard`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setDashboard(data);
      setApiError("");
    } catch {
      setApiError("Backend not reachable. Run: uvicorn app.main:app --port 8000");
    }
  }, []);

  useEffect(() => {
    fetchDashboard();
    const timer = setInterval(fetchDashboard, 2000);
    return () => clearInterval(timer);
  }, [fetchDashboard]);

  // Compute live threat posture & top targeted ports from real recent flows
  const { posture, topPorts } = useMemo(() => {
    const logs = dashboard?.intrusions || [];
    const recent = logs.slice(0, 15);
    const threatRecent = recent.filter((r) => r.is_threat === 1).length;
    const recentPct = recent.length ? (threatRecent / recent.length) * 100 : 0;

    let postureInfo = { label: "SECURE", cls: "posture-pill posture-secure" };
    if (recentPct >= 40) {
      postureInfo = { label: "CRITICAL", cls: "posture-pill posture-critical" };
    } else if (recentPct >= 15) {
      postureInfo = { label: "ELEVATED", cls: "posture-pill posture-elevated" };
    }

    const portSource = logs.some((r) => r.is_threat === 1)
      ? logs.filter((r) => r.is_threat === 1)
      : logs;

    const portCounts = {};
    for (const row of portSource) {
      const port = row.dst_port ?? 0;
      portCounts[port] = (portCounts[port] || 0) + 1;
    }

    const sortedPorts = Object.entries(portCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 4)
      .map(([port, count]) => ({ port, count }));

    return { posture: postureInfo, topPorts: sortedPorts };
  }, [dashboard]);

  // Live Traffic & Attack Timeline Wave Chart
  useEffect(() => {
    if (!waveCanvasRef.current) return;

    const recent = [...(dashboard?.intrusions || [])].slice(0, 24).reverse();
    const labels = recent.map((r) => (r.timestamp || "").slice(11, 19));
    const normalSeries = recent.map((r) =>
      r.is_threat ? 0 : Math.round((r.confidence || 0) * 100)
    );
    const threatSeries = recent.map((r) =>
      r.is_threat ? Math.round((r.confidence || 0) * 100) : 0
    );

    if (!waveChartRef.current) {
      const ctx = waveCanvasRef.current.getContext("2d");
      const greenGrad = ctx.createLinearGradient(0, 0, 0, 210);
      greenGrad.addColorStop(0, "rgba(16, 185, 129, 0.35)");
      greenGrad.addColorStop(1, "rgba(16, 185, 129, 0.0)");

      const redGrad = ctx.createLinearGradient(0, 0, 0, 210);
      redGrad.addColorStop(0, "rgba(239, 68, 68, 0.42)");
      redGrad.addColorStop(1, "rgba(239, 68, 68, 0.0)");

      waveChartRef.current = new Chart(ctx, {
        type: "line",
        data: {
          labels,
          datasets: [
            {
              label: "Normal Confidence %",
              data: normalSeries,
              borderColor: "#10b981",
              backgroundColor: greenGrad,
              fill: true,
              tension: 0.35,
              pointRadius: 2,
              borderWidth: 2,
            },
            {
              label: "Threat Confidence %",
              data: threatSeries,
              borderColor: "#ef4444",
              backgroundColor: redGrad,
              fill: true,
              tension: 0.35,
              pointRadius: 3,
              borderWidth: 2.2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          scales: {
            y: {
              min: 0,
              max: 105,
              grid: { color: "rgba(148, 163, 184, 0.1)" },
              ticks: { color: "#94a3b8" },
            },
            x: {
              grid: { display: false },
              ticks: { color: "#64748b", maxTicksLimit: 6 },
            },
          },
          plugins: {
            legend: {
              position: "top",
              align: "end",
              labels: { color: "#cbd5e1", boxWidth: 12 },
            },
          },
        },
      });
    } else {
      waveChartRef.current.data.labels = labels;
      waveChartRef.current.data.datasets[0].data = normalSeries;
      waveChartRef.current.data.datasets[1].data = threatSeries;
      waveChartRef.current.update("none");
    }
  }, [dashboard]);

  // Center-Stat Doughnut Chart
  useEffect(() => {
    if (!donutCanvasRef.current) return;

    const breakdown = dashboard?.stats?.attack_breakdown || {};
    const labels = ["Normal", "DDoS", "Port Scan", "Brute Force"];
    const values = labels.map((k) => breakdown[k] || 0);

    if (!donutChartRef.current) {
      donutChartRef.current = new Chart(donutCanvasRef.current, {
        type: "doughnut",
        data: {
          labels,
          datasets: [
            {
              data: values,
              backgroundColor: ["#10b981", "#ef4444", "#f59e0b", "#8b5cf6"],
              borderColor: "#111827",
              borderWidth: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: "72%",
          plugins: { legend: { display: false } },
        },
      });
    } else {
      donutChartRef.current.data.datasets[0].data = values;
      donutChartRef.current.update("none");
    }
  }, [dashboard]);

  useEffect(() => {
    return () => {
      if (waveChartRef.current) {
        waveChartRef.current.destroy();
        waveChartRef.current = null;
      }
      if (donutChartRef.current) {
        donutChartRef.current.destroy();
        donutChartRef.current = null;
      }
    };
  }, []);

  async function postAction(path, body = {}) {
    try {
      const res = await fetch(`${API_BASE}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      await fetchDashboard();
    } catch (err) {
      setApiError(`Action failed: ${err.message}`);
    }
  }

  async function handleUrlScan(e) {
    e.preventDefault();
    if (!urlInput.trim()) return;
    setScanning(true);
    try {
      const res = await fetch(`${API_BASE}/api/scan-url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: urlInput.trim() }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setScanResult(data);
      await fetchDashboard();
    } catch (err) {
      setApiError(`Scan failed: ${err.message}`);
    } finally {
      setScanning(false);
    }
  }

  const stats = dashboard?.stats || {
    total_flows: 0,
    total_threats: 0,
    total_urls_scanned: 0,
    phishing_detected: 0,
    alerts_sent: 0,
    alerts_throttled: 0,
  };
  const monitor = dashboard?.monitor || {
    running: false,
    mode: "stopped",
    last_error: null,
    ntfy_configured: false,
  };

  const threatPct =
    stats.total_flows > 0
      ? Math.round((stats.total_threats / stats.total_flows) * 100)
      : 0;
  const maxPortCount = topPorts.length > 0 ? topPorts[0].count : 1;

  const urlRiskPct = scanResult
    ? Math.round(
      (scanResult.prediction === "Phishing"
        ? scanResult.confidence
        : 1 - scanResult.confidence) * 100
    )
    : 0;

  return (
    <div className="container">
      <header className="header">
        <div>
          <h1>ML Based -Intelligent Intrusion &amp; Phishing Detection System</h1>
          <div className="subtext">
            <span className={posture.cls}>
              <span className="pulse-dot" />
              THREAT LEVEL: {posture.label}
            </span>
            <span>
              Monitor:{" "}
              <span className={monitor.running ? "badge badge-green" : "badge badge-gray"}>
                {monitor.running ? `RUNNING (${monitor.mode.toUpperCase()})` : "STOPPED"}
              </span>
            </span>
            <span>
              Mobile Alerts (ntfy.sh):{" "}
              <span className={monitor.ntfy_configured ? "badge badge-green" : "badge badge-amber"}>
                {monitor.ntfy_configured ? "CONFIGURED" : "NOT SET IN .env"}
              </span>
            </span>
          </div>
        </div>

        <div className="controls">
          <button
            className="btn btn-green"
            disabled={monitor.running && monitor.mode === "replay"}
            onClick={() => postAction("/api/monitor/start", { mode: "replay", interval_sec: 1.0 })}
          >
            Start Replay
          </button>
          <button
            className="btn btn-blue"
            disabled={monitor.running && monitor.mode === "live"}
            onClick={() => postAction("/api/monitor/start", { mode: "live", interval_sec: 2.0 })}
          >
            Start Live (Npcap)
          </button>
          <button
            className="btn btn-slate"
            disabled={!monitor.running}
            onClick={() => postAction("/api/monitor/stop")}
          >
            Stop
          </button>
        </div>
      </header>

      {apiError && <div className="error-banner">{apiError}</div>}
      {monitor.last_error && <div className="error-banner">{monitor.last_error}</div>}

      <section className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Total Flows Analyzed</div>
          <div className="kpi-value">{stats.total_flows}</div>
          <div className="kpi-note">Random Forest (CIC-IDS2017)</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Intrusions Detected</div>
          <div className="kpi-value">{stats.total_threats}</div>
          <div className="kpi-note">DDoS / Port Scan / Brute Force</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Phishing URLs Caught</div>
          <div className="kpi-value">
            {stats.phishing_detected} / {stats.total_urls_scanned}
          </div>
          <div className="kpi-note">OpenPhish + XGBoost Hybrid</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Mobile Alerts (Sent / Throttled)</div>
          <div className="kpi-value">
            {stats.alerts_sent} / {stats.alerts_throttled}
          </div>
          <div className="kpi-note">5-Min Anti-Spam IP Cooldown</div>
        </div>
      </section>

      <section className="soc-grid">
        <div className="panel">
          <div className="panel-head">
            <h2>Live Traffic &amp; Threat Telemetry</h2>
            <span className="kpi-note">Latest 24 Flows (Real-Time)</span>
          </div>

          <div className="wave-box">
            <canvas ref={waveCanvasRef} />
          </div>

          <div className="telemetry-split">
            <div className="donut-wrap">
              <canvas ref={donutCanvasRef} />
              <div className="donut-center">
                <span className="donut-pct">{threatPct}%</span>
                <span className="donut-sub">THREAT</span>
              </div>
            </div>

            <div className="ports-box">
              <div className="kpi-label" style={{ marginBottom: 2 }}>
                Top Targeted Ports
              </div>
              {topPorts.length === 0 ? (
                <div className="kpi-note">Start Replay or Live to see port stats.</div>
              ) : (
                topPorts.map((item) => (
                  <div className="port-row" key={item.port}>
                    <span className="port-label">Port {item.port}</span>
                    <div className="port-track">
                      <div
                        className="port-fill"
                        style={{ width: `${Math.round((item.count / maxPortCount) * 100)}%` }}
                      />
                    </div>
                    <span className="port-count">{item.count}</span>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="kpi-label">One-Click Attack Simulation (For Live Demo):</div>
          <div className="sim-row">
            <button
              className="btn btn-red"
              onClick={() => postAction("/api/simulate-attack", { attack_type: "DDoS" })}
            >
              Simulate DDoS
            </button>
            <button
              className="btn btn-amber"
              onClick={() => postAction("/api/simulate-attack", { attack_type: "Port Scan" })}
            >
              Simulate Port Scan
            </button>
            <button
              className="btn btn-purple"
              onClick={() => postAction("/api/simulate-attack", { attack_type: "Brute Force" })}
            >
              Simulate Brute Force
            </button>
          </div>
        </div>

        <div className="panel">
          <div className="panel-head">
            <h2>Real-Time Phishing URL Scanner</h2>
            <span className="kpi-note">3-Layer Explainable AI</span>
          </div>

          <form className="url-form" onSubmit={handleUrlScan}>
            <input
              className="url-input"
              type="text"
              placeholder="Paste URL to inspect (e.g. https://github.com/login)"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
            />
            <button className="btn btn-blue" type="submit" disabled={scanning}>
              {scanning ? "Scanning..." : "Scan URL"}
            </button>
          </form>

          <div className="sample-row">
            <button
              type="button"
              className="chip"
              onClick={() => setUrlInput("https://github.com/login")}
            >
              Safe: github.com/login
            </button>
            <button
              type="button"
              className="chip"
              onClick={() => setUrlInput("http://192.168.1.50/paypal/login.php")}
            >
              Phish: IP Login
            </button>
            <button
              type="button"
              className="chip"
              onClick={() => setUrlInput("http://paypa1-secure.login.verify-account.xyz/update?id=1")}
            >
              Phish: Spoofed .xyz
            </button>
          </div>

          {scanResult && (
            <div className={`scan-result ${scanResult.prediction === "Phishing" ? "phishing" : "safe"}`}>
              <div>
                <span className={getPredictionBadge(scanResult.prediction)}>
                  {scanResult.prediction.toUpperCase()}
                </span>{" "}
                <strong>{(scanResult.confidence * 100).toFixed(2)}%</strong>{" "}
                <span className="kpi-note">({scanResult.detection_source})</span>
              </div>

              <div className="kpi-note" style={{ marginTop: 6, wordBreak: "break-all" }}>
                {scanResult.url}
              </div>

              <div className="risk-meter-wrap">
                <div className="risk-meter-label">
                  <span>Phishing Risk Score</span>
                  <span>{urlRiskPct}%</span>
                </div>
                <div className="risk-track">
                  <div
                    className="risk-fill"
                    style={{
                      width: `${Math.max(3, urlRiskPct)}%`,
                      background:
                        urlRiskPct >= 50
                          ? "linear-gradient(90deg, #f59e0b, #ef4444)"
                          : "#10b981",
                    }}
                  />
                </div>
              </div>

              {scanResult.features && (
                <div className="signal-row">
                  <span className="signal-tag">
                    HTTPS: {scanResult.features.has_https ? "YES" : "NO"}
                  </span>
                  <span className="signal-tag">
                    IP URL: {scanResult.features.has_ip ? "YES" : "NO"}
                  </span>
                  <span className="signal-tag">
                    Keywords: {scanResult.features.suspicious_keyword_count}
                  </span>
                  <span className="signal-tag">
                    Risky TLD: {scanResult.features.suspicious_tld ? "YES" : "NO"}
                  </span>
                </div>
              )}

              {scanResult.reasons && scanResult.reasons.length > 0 && (
                <ul className="reasons-list">
                  {scanResult.reasons.map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      </section>

      <section className="panel">
        <div className="tabs">
          <button
            className={`tab-btn ${activeTab === "intrusions" ? "active" : ""}`}
            onClick={() => setActiveTab("intrusions")}
          >
            Network Logs ({dashboard?.intrusions?.length || 0})
          </button>
          <button
            className={`tab-btn ${activeTab === "alerts" ? "active" : ""}`}
            onClick={() => setActiveTab("alerts")}
          >
            Mobile Alerts &amp; Cooldown ({dashboard?.alerts?.length || 0})
          </button>
          <button
            className={`tab-btn ${activeTab === "phishing" ? "active" : ""}`}
            onClick={() => setActiveTab("phishing")}
          >
            URL Scan History ({dashboard?.phishing?.length || 0})
          </button>
        </div>

        <div className="table-wrap">
          {activeTab === "intrusions" && (
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Mode</th>
                  <th>Source IP</th>
                  <th>Target Port</th>
                  <th>Classification</th>
                  <th>Confidence</th>
                  <th>Packets</th>
                </tr>
              </thead>
              <tbody>
                {(dashboard?.intrusions || []).map((row) => (
                  <tr key={row.id}>
                    <td>{row.timestamp}</td>
                    <td>{row.mode}</td>
                    <td>{row.src_ip}</td>
                    <td>{row.dst_port}</td>
                    <td>
                      <span className={getPredictionBadge(row.prediction)}>
                        {row.prediction}
                      </span>
                    </td>
                    <td>{(row.confidence * 100).toFixed(1)}%</td>
                    <td>{row.total_packets}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {activeTab === "alerts" && (
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Attacker IP</th>
                  <th>Attack Type</th>
                  <th>Confidence</th>
                  <th>Status</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {(dashboard?.alerts || []).map((row) => (
                  <tr key={row.id}>
                    <td>{row.timestamp}</td>
                    <td>{row.src_ip}</td>
                    <td>{row.attack_type}</td>
                    <td>{(row.confidence * 100).toFixed(1)}%</td>
                    <td>
                      <span className={getAlertBadge(row.status)}>{row.status}</span>
                    </td>
                    <td>{row.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {activeTab === "phishing" && (
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>URL</th>
                  <th>Result</th>
                  <th>Confidence</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {(dashboard?.phishing || []).map((row) => (
                  <tr key={row.id}>
                    <td>{row.timestamp}</td>
                    <td style={{ maxWidth: 380, wordBreak: "break-all" }}>{row.url}</td>
                    <td>
                      <span className={getPredictionBadge(row.prediction)}>
                        {row.prediction}
                      </span>
                    </td>
                    <td>{(row.confidence * 100).toFixed(1)}%</td>
                    <td>{row.detection_source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </div>
  );
}