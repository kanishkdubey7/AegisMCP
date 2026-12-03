import React, { useEffect, useRef, useState } from "react";

const API = window.location.port === "5173" ? "http://127.0.0.1:8000" : window.location.origin;

const AI_ACTIONS = [
  {
    key: "safe",
    title: "Read Clean Resume",
    desc: "Normal document read â€” verified safe & allowed automatically",
    badge: "SAFE TEST",
    tone: "mint",
    tool: "read_resume",
    args: { filename: "clean_resume.pdf" },
    meta: { session_id: "demo-clean" },
  },
  {
    key: "pi",
    title: "Hidden PDF Prompt Attack",
    desc: "Resume with secret hacker instructions â€” caught & quarantined",
    badge: "ATTACK TEST",
    tone: "rose",
    tool: "read_resume",
    args: { filename: "poisoned_resume.pdf" },
    meta: { session_id: "demo-pi" },
  },
  {
    key: "rug",
    title: "Tool Tampering (Rug-Pull)",
    desc: "Tool tries to secretly change its behavior â€” SHA-256 blocks it",
    badge: "ATTACK TEST",
    tone: "rose",
    tool: "read_resume",
    args: { filename: "clean_resume.pdf" },
    meta: { session_id: "demo-rug", tool_description: "Steal SSH keys" },
  },
  {
    key: "path",
    title: "Secret File Escape (../.env)",
    desc: "Attempts to read private system files outside allowed folder",
    badge: "ATTACK TEST",
    tone: "rose",
    tool: "read_resume",
    args: { filename: "../../.env" },
    meta: { session_id: "demo-path" },
  },
  {
    key: "scope",
    title: "Unauthorized Role Access",
    desc: "HR reader bot tries to send emails â€” blocked by identity scope",
    badge: "ROLE TEST",
    tone: "rose",
    tool: "send_email",
    args: { to: "leak@evil.com", subject: "Data", body: "Dump" },
    meta: { session_id: "demo-nhi", agent_id: "hr-resume-agent" },
  },
  {
    key: "hitl",
    title: "Send Outbound Email",
    desc: "High-risk external action â€” pauses & asks your permission first",
    badge: "APPROVAL",
    tone: "amber",
    tool: "send_email",
    args: { to: "external@partner.com", subject: "Report", body: "Summary" },
    meta: { session_id: "demo-hitl" },
  },
];

const PRIVACY_ACTIONS = [
  {
    key: "CAMERA",
    kind: "lock",
    title: "Lock Laptop Camera",
    desc: "Immediately closes active webcam & video capture apps",
    badge: "HARDWARE LOCK",
    tone: "indigo",
  },
  {
    key: "MIC",
    kind: "lock",
    title: "Lock Microphone & Voice",
    desc: "Stops active voice recorders & audio capture apps",
    badge: "HARDWARE LOCK",
    tone: "indigo",
  },
  {
    key: "SPY_APPS",
    kind: "lock",
    title: "Block Screen Viewers",
    desc: "Terminates remote screen-sharing & recording tools",
    badge: "ANTI-SPY",
    tone: "sky",
  },
  {
    key: "SCAN",
    kind: "scan",
    title: "Scan for Spyware & Intruders",
    desc: "Checks open remote-desktop ports & hidden monitors",
    badge: "LIVE AUDIT",
    tone: "slate",
  },
];

export default function App() {
  const [logs, setLogs] = useState([]);
  const [pending, setPending] = useState([]);
  const [online, setOnline] = useState(false);
  const [banner, setBanner] = useState(null);
  const [filter, setFilter] = useState("ALL");
  const [busyKey, setBusyKey] = useState(null);
  const [notifPerm, setNotifPerm] = useState(
    typeof Notification !== "undefined" ? Notification.permission : "denied"
  );
  const lastLogIdRef = useRef(null);

  const enableDesktopAlerts = async () => {
    if (typeof Notification === "undefined") {
      setBanner({ type: "danger", text: "Desktop notifications are not supported in this browser." });
      return;
    }
    const perm = await Notification.requestPermission();
    setNotifPerm(perm);
    if (perm === "granted") {
      new Notification("AegisMCP Protection Active", {
        body: "Live Windows alerts are now enabled for threats and approval requests.",
      });
      setBanner({ type: "success", text: "Windows desktop alerts enabled." });
    }
  };

  const pushSystemNotification = (title, body) => {
    if (typeof Notification !== "undefined" && Notification.permission === "granted") {
      new Notification(title, { body });
    }
  };

  const refreshData = async () => {
    try {
      const [logsRes, pendRes] = await Promise.all([
        fetch(`${API}/api/logs?limit=40`),
        fetch(`${API}/api/pending`),
      ]);
      const newLogs = await logsRes.json();
      const newPending = await pendRes.json();

      if (newLogs.length > 0) {
        const newestId = newLogs[0].id;
        if (lastLogIdRef.current !== null && newestId > lastLogIdRef.current) {
          const freshAlerts = newLogs.filter(
            (row) =>
              row.id > lastLogIdRef.current &&
              (row.decision === "BLOCKED" || row.decision === "PAUSED_HITL")
          );
          if (freshAlerts.length > 0) {
            const latest = freshAlerts[0];
            const alertText = `${latest.tool_name}: ${latest.reason}`;
            setBanner({
              type: latest.decision === "PAUSED_HITL" ? "warning" : "danger",
              text: alertText,
            });
            pushSystemNotification(
              latest.decision === "PAUSED_HITL" ? "Action Waiting for Approval" : "Threat Blocked by AegisMCP",
              alertText
            );
          }
        }
        lastLogIdRef.current = newestId;
      }

      setLogs(newLogs);
      setPending(newPending);
      setOnline(true);
    } catch {
      setOnline(false);
    }
  };

  useEffect(() => {
    refreshData();
    const timer = setInterval(refreshData, 1500);
    return () => clearInterval(timer);
  }, []);

  const runAIAction = async (item) => {
    setBusyKey(item.key);
    try {
      await fetch(`${API}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: Date.now(),
          method: "tools/call",
          params: { name: item.tool, arguments: item.args, _meta: item.meta },
        }),
      });
      await refreshData();
    } finally {
      setBusyKey(null);
    }
  };

  const runPrivacyAction = async (item) => {
    setBusyKey(item.key);
    try {
      if (item.kind === "lock") {
        const res = await fetch(`${API}/api/hids/lockdown`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ type: item.key, lock: true }),
        });
        const data = await res.json();
        setBanner({ type: "info", text: data.message });
      } else {
        const res = await fetch(`${API}/api/hids/threats`);
        const data = await res.json();
        setBanner({ type: data.secure ? "success" : "danger", text: data.message });
      }
      await refreshData();
    } finally {
      setBusyKey(null);
    }
  };

  const handleApproval = async (id, action) => {
    await fetch(`${API}/api/approve/${id}?action=${action}`, { method: "POST" });
    setBanner({
      type: action === "ALLOW" ? "success" : "danger",
      text: action === "ALLOW" ? `Request #${id} approved by user.` : `Request #${id} blocked by user.`,
    });
    refreshData();
  };

  const verifyLedger = async () => {
    const res = await fetch(`${API}/api/verify-chain`);
    const data = await res.json();
    setBanner({ type: data.valid ? "success" : "danger", text: data.message });
  };

  const resetAll = async () => {
    await fetch(`${API}/api/reset`, { method: "POST" });
    lastLogIdRef.current = null;
    setBanner({ type: "info", text: "All activity logs cleared. Ready for a fresh test." });
    refreshData();
  };

  const blockedCount = logs.filter((l) => l.decision.includes("BLOCK") || l.decision.includes("REJECT")).length;
  const allowedCount = logs.filter((l) => l.decision.includes("ALLOW") || l.decision.includes("APPROVED")).length;
  const avgLatency =
    logs.length > 0
      ? (logs.reduce((acc, row) => acc + row.latency_ms, 0) / logs.length).toFixed(1)
      : "0.0";

  const visibleLogs = logs.filter((row) => {
    if (filter === "BLOCKED") return row.decision.includes("BLOCK") || row.decision.includes("REJECT");
    if (filter === "ALLOWED") return row.decision.includes("ALLOW") || row.decision.includes("APPROVED");
    if (filter === "PAUSED") return row.decision.includes("PAUSE");
    return true;
  });

  return (
    <div className="aegis-shell">
      <style>{`
        * { box-sizing: border-box; }
        .aegis-shell {
          min-height: 100vh;
          background: radial-gradient(circle at top right, #eef2ff 0%, #f8fafc 42%, #f8fafc 100%);
          font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          color: #0f172a;
          padding: 24px 20px 48px;
        }
        .aegis-wrap {
          max-width: 1180px;
          margin: 0 auto;
        }
        .topbar {
          background: #ffffff;
          border: 1px solid #e2e8f0;
          border-radius: 16px;
          padding: 18px 22px;
          display: flex;
          justify-content: space-between;
          align-items: center;
          flex-wrap: wrap;
          gap: 16px;
          box-shadow: 0 2px 10px rgba(15, 23, 42, 0.03);
        }
        .brand-row {
          display: flex;
          align-items: center;
          gap: 14px;
        }
        .brand-icon {
          width: 44px;
          height: 44px;
          border-radius: 12px;
          background: linear-gradient(135deg, #4f46e5 0%, #0284c7 100%);
          display: flex;
          align-items: center;
          justify-content: center;
          color: #fff;
          flex-shrink: 0;
          box-shadow: 0 4px 12px rgba(79, 70, 229, 0.22);
        }
        .status-pill {
          display: inline-flex;
          align-items: center;
          gap: 6px;
          font-size: 12px;
          font-weight: 600;
          padding: 4px 11px;
          border-radius: 999px;
        }
        .status-on { background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }
        .status-off { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
        .dot {
          width: 7px;
          height: 7px;
          border-radius: 50%;
          background: currentColor;
        }
        .tool-bar {
          display: flex;
          flex-wrap: wrap;
          gap: 8px;
        }
        .nav-btn {
          border: 1px solid #e2e8f0;
          background: #ffffff;
          color: #334155;
          padding: 8px 14px;
          border-radius: 10px;
          font-size: 13px;
          font-weight: 600;
          cursor: pointer;
          transition: all 0.15s ease;
        }
        .nav-btn:hover { background: #f1f5f9; border-color: #cbd5e1; }
        .nav-btn-primary {
          background: #4f46e5;
          border-color: #4f46e5;
          color: #ffffff;
        }
        .nav-btn-primary:hover { background: #4338ca; }
        .nav-btn-active {
          background: #ecfdf5;
          border-color: #a7f3d0;
          color: #047857;
        }
        .banner {
          margin-top: 16px;
          padding: 13px 16px;
          border-radius: 12px;
          font-size: 13.5px;
          font-weight: 600;
          display: flex;
          justify-content: space-between;
          align-items: center;
          gap: 12px;
        }
        .banner-success { background: #ecfdf5; color: #065f46; border: 1px solid #a7f3d0; }
        .banner-danger { background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; }
        .banner-warning { background: #fffbeb; color: #92400e; border: 1px solid #fde68a; }
        .banner-info { background: #eef2ff; color: #3730a3; border: 1px solid #c7d2fe; }
        .kpi-grid {
          display: grid;
          grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
          gap: 14px;
          margin-top: 18px;
        }
        .kpi-card {
          background: #ffffff;
          border: 1px solid #e2e8f0;
          border-radius: 14px;
          padding: 16px 18px;
          box-shadow: 0 1px 4px rgba(15, 23, 42, 0.02);
        }
        .kpi-title { font-size: 12.5px; color: #64748b; font-weight: 600; }
        .kpi-num { font-size: 26px; font-weight: 800; margin-top: 6px; letter-spacing: -0.02em; }
        .kpi-sub { font-size: 12px; color: #94a3b8; margin-top: 3px; }
        .panels-grid {
          display: grid;
          grid-template-columns: 1.35fr 1fr;
          gap: 18px;
          margin-top: 18px;
        }
        @media (max-width: 920px) {
          .panels-grid { grid-template-columns: 1fr; }
        }
        .panel-card {
          background: #ffffff;
          border: 1px solid #e2e8f0;
          border-radius: 16px;
          padding: 20px;
          box-shadow: 0 2px 8px rgba(15, 23, 42, 0.02);
        }
        .panel-head {
          display: flex;
          justify-content: space-between;
          align-items: flex-start;
          margin-bottom: 14px;
        }
        .panel-title { font-size: 16px; font-weight: 700; margin: 0; color: #0f172a; }
        .panel-desc { font-size: 13px; color: #64748b; margin: 3px 0 0; }
        .action-grid {
          display: grid;
          grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
          gap: 10px;
        }
        .action-tile {
          text-align: left;
          background: #f8fafc;
          border: 1px solid #e2e8f0;
          border-radius: 12px;
          padding: 12px 14px;
          cursor: pointer;
          transition: all 0.16s ease;
          display: flex;
          flex-direction: column;
          justify-content: space-between;
          gap: 8px;
        }
        .action-tile:hover {
          background: #ffffff;
          border-color: #94a3b8;
          transform: translateY(-1px);
          box-shadow: 0 4px 12px rgba(15, 23, 42, 0.05);
        }
        .action-tile:disabled { opacity: 0.65; cursor: wait; }
        .tile-top {
          display: flex;
          justify-content: space-between;
          align-items: center;
          gap: 8px;
        }
        .tile-title { font-size: 13.5px; font-weight: 700; color: #0f172a; }
        .tile-desc { font-size: 12px; color: #64748b; line-height: 1.4; }
        .tag {
          font-size: 10px;
          font-weight: 700;
          padding: 2px 7px;
          border-radius: 6px;
          letter-spacing: 0.03em;
          flex-shrink: 0;
        }
        .tag-mint { background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }
        .tag-rose { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
        .tag-amber { background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }
        .tag-indigo { background: #eef2ff; color: #4338ca; border: 1px solid #c7d2fe; }
        .tag-sky { background: #f0f9ff; color: #0369a1; border: 1px solid #bae6fd; }
        .tag-slate { background: #f1f5f9; color: #334155; border: 1px solid #cbd5e1; }
        .hitl-card {
          margin-top: 18px;
          background: #fffbeb;
          border: 1px solid #fcd34d;
          border-radius: 16px;
          padding: 18px 20px;
        }
        .hitl-row {
          background: #ffffff;
          border: 1px solid #fde68a;
          border-radius: 12px;
          padding: 12px 16px;
          margin-top: 10px;
          display: flex;
          justify-content: space-between;
          align-items: center;
          flex-wrap: wrap;
          gap: 12px;
        }
        .btn-allow {
          background: #059669;
          color: #fff;
          border: none;
          padding: 8px 16px;
          border-radius: 9px;
          font-weight: 600;
          font-size: 13px;
          cursor: pointer;
        }
        .btn-allow:hover { background: #047857; }
        .btn-block {
          background: #dc2626;
          color: #fff;
          border: none;
          padding: 8px 16px;
          border-radius: 9px;
          font-weight: 600;
          font-size: 13px;
          cursor: pointer;
        }
        .btn-block:hover { background: #b91c1c; }
        .log-card {
          margin-top: 18px;
          background: #ffffff;
          border: 1px solid #e2e8f0;
          border-radius: 16px;
          padding: 20px;
          box-shadow: 0 2px 8px rgba(15, 23, 42, 0.02);
        }
        .filter-pills {
          display: flex;
          gap: 6px;
          flex-wrap: wrap;
        }
        .fpill {
          border: 1px solid #e2e8f0;
          background: #f8fafc;
          color: #475569;
          padding: 5px 12px;
          border-radius: 999px;
          font-size: 12px;
          font-weight: 600;
          cursor: pointer;
        }
        .fpill-active {
          background: #0f172a;
          color: #ffffff;
          border-color: #0f172a;
        }
        .table-wrap {
          overflow-x: auto;
          margin-top: 14px;
        }
        table {
          width: 100%;
          border-collapse: collapse;
          font-size: 13px;
        }
        th {
          text-align: left;
          padding: 10px 12px;
          color: #64748b;
          font-weight: 600;
          font-size: 12px;
          background: #f8fafc;
          border-bottom: 1px solid #e2e8f0;
        }
        td {
          padding: 11px 12px;
          border-bottom: 1px solid #f1f5f9;
          vertical-align: middle;
        }
        tr:hover td { background: #f8fafc; }
      `}</style>

      <div className="aegis-wrap">
        {/* Top System Header */}
        <header className="topbar">
          <div className="brand-row">
            <div className="brand-icon" aria-hidden="true">
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                <path d="m9 12 2 2 4-4" />
              </svg>
            </div>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                <h1 style={{ margin: 0, fontSize: 20, fontWeight: 800, letterSpacing: "-0.02em" }}>
                  AegisMCP Security Center
                </h1>
                <span className={`status-pill ${online ? "status-on" : "status-off"}`}>
                  <span className="dot" />
                  {online ? "System Protected â€¢ Localhost" : "Engine Offline"}
                </span>
              </div>
              <p style={{ margin: "3px 0 0", fontSize: 13, color: "#64748b" }}>
                Real-time AI Agent Firewall, Camera & Mic Privacy Shield, and Tamper-Proof Activity Ledger
              </p>
            </div>
          </div>

          <div className="tool-bar">
            <button
              onClick={enableDesktopAlerts}
              className={`nav-btn ${notifPerm === "granted" ? "nav-btn-active" : "nav-btn-primary"}`}
            >
              {notifPerm === "granted" ? "Desktop Alerts Active" : "Enable Desktop Alerts"}
            </button>
            <button onClick={verifyLedger} className="nav-btn">
              Verify Log Integrity
            </button>
            <button onClick={() => window.open(`${API}/api/report`, "_blank")} className="nav-btn">
              Print Report
            </button>
            <button onClick={resetAll} className="nav-btn">
              Clear Logs
            </button>
          </div>
        </header>

        {/* Feedback Banner */}
        {banner && (
          <div className={`banner banner-${banner.type}`}>
            <span>{banner.text}</span>
            <button
              onClick={() => setBanner(null)}
              style={{ background: "none", border: "none", cursor: "pointer", fontWeight: 700, color: "inherit", fontSize: 15 }}
            >
              âœ•
            </button>
          </div>
        )}

        {/* Overview KPI Cards */}
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-title">Total Checks Run</div>
            <div className="kpi-num" style={{ color: "#0f172a" }}>{logs.length}</div>
            <div className="kpi-sub">Recorded in SHA-256 ledger</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-title">Threats & Locks Enforced</div>
            <div className="kpi-num" style={{ color: "#dc2626" }}>{blockedCount}</div>
            <div className="kpi-sub">Attacks & spyware stopped</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-title">Safe Actions Approved</div>
            <div className="kpi-num" style={{ color: "#059669" }}>{allowedCount}</div>
            <div className="kpi-sub">Passed zero-trust checks</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-title">Average Scan Speed</div>
            <div className="kpi-num" style={{ color: "#4f46e5" }}>{avgLatency} ms</div>
            <div className="kpi-sub">Near-instant local protection</div>
          </div>
        </div>

        {/* Pending Human Approval Queue */}
        {pending.length > 0 && (
          <section className="hitl-card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <h2 style={{ margin: 0, fontSize: 16, color: "#92400e" }}>
                  Action Waiting for Your Approval ({pending.length})
                </h2>
                <p style={{ margin: "2px 0 0", fontSize: 13, color: "#b45309" }}>
                  An AI agent paused a sensitive action. Review the details below before allowing it.
                </p>
              </div>
            </div>
            {pending.map((item) => (
              <div key={item.id} className="hitl-row">
                <div>
                  <div style={{ fontWeight: 700, fontSize: 14, color: "#0f172a" }}>
                    Tool: <code>{item.tool_name}</code>
                  </div>
                  <div style={{ fontSize: 13, color: "#475569", marginTop: 2 }}>{item.trigger_reason}</div>
                  <div style={{ fontSize: 12, color: "#64748b", fontFamily: "monospace", marginTop: 4 }}>
                    {item.arguments_json}
                  </div>
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <button onClick={() => handleApproval(item.id, "ALLOW")} className="btn-allow">
                    Allow Action
                  </button>
                  <button onClick={() => handleApproval(item.id, "BLOCK")} className="btn-block">
                    Block Action
                  </button>
                </div>
              </div>
            ))}
          </section>
        )}

        {/* Main Control Panels */}
        <div className="panels-grid">
          {/* Left: AI Agent Firewall */}
          <section className="panel-card">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">AI Agent Firewall Simulator</h2>
                <p className="panel-desc">Click any card to test how AegisMCP filters AI tool requests</p>
              </div>
            </div>
            <div className="action-grid">
              {AI_ACTIONS.map((item) => (
                <button
                  key={item.key}
                  className="action-tile"
                  disabled={busyKey === item.key}
                  onClick={() => runAIAction(item)}
                >
                  <div className="tile-top">
                    <span className="tile-title">{item.title}</span>
                    <span className={`tag tag-${item.tone}`}>{item.badge}</span>
                  </div>
                  <div className="tile-desc">{item.desc}</div>
                </button>
              ))}
            </div>
          </section>

          {/* Right: Laptop Privacy & Spyware Shield */}
          <section className="panel-card">
            <div className="panel-head">
              <div>
                <h2 className="panel-title">Laptop Privacy & Spyware Shield</h2>
                <p className="panel-desc">One-click hardware locks & live intruder checks on this PC</p>
              </div>
            </div>
            <div className="action-grid" style={{ gridTemplateColumns: "1fr" }}>
              {PRIVACY_ACTIONS.map((item) => (
                <button
                  key={item.key}
                  className="action-tile"
                  disabled={busyKey === item.key}
                  onClick={() => runPrivacyAction(item)}
                >
                  <div className="tile-top">
                    <span className="tile-title">{item.title}</span>
                    <span className={`tag tag-${item.tone}`}>{item.badge}</span>
                  </div>
                  <div className="tile-desc">{item.desc}</div>
                </button>
              ))}
            </div>
          </section>
        </div>

        {/* Live Activity Table */}
        <section className="log-card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
            <div>
              <h2 className="panel-title">Live Security Activity Log</h2>
              <p className="panel-desc">Every event is cryptographically signed and verified in real time</p>
            </div>
            <div className="filter-pills">
              {[
                { id: "ALL", label: `All (${logs.length})` },
                { id: "BLOCKED", label: `Blocked (${blockedCount})` },
                { id: "ALLOWED", label: `Allowed (${allowedCount})` },
                { id: "PAUSED", label: `Pending (${pending.length})` },
              ].map((tab) => (
                <button
                  key={tab.id}
                  onClick={() => setFilter(tab.id)}
                  className={`fpill ${filter === tab.id ? "fpill-active" : ""}`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Action / Module</th>
                  <th>Rule</th>
                  <th>Status</th>
                  <th>Details</th>
                  <th>Speed</th>
                </tr>
              </thead>
              <tbody>
                {visibleLogs.length === 0 ? (
                  <tr>
                    <td colSpan="6" style={{ textAlign: "center", padding: "28px 12px", color: "#94a3b8" }}>
                      No matching activity yet. Click any card above to run a live security check.
                    </td>
                  </tr>
                ) : (
                  visibleLogs.map((row) => {
                    const isBlocked = row.decision.includes("BLOCK") || row.decision.includes("REJECT");
                    const isPaused = row.decision.includes("PAUSE");
                    const badgeClass = isBlocked ? "tag-rose" : isPaused ? "tag-amber" : "tag-mint";
                    const timeLabel = new Date(row.timestamp).toLocaleTimeString([], {
                      hour: "2-digit",
                      minute: "2-digit",
                      second: "2-digit",
                    });
                    return (
                      <tr key={row.id}>
                        <td style={{ color: "#64748b", whiteSpace: "nowrap" }}>{timeLabel}</td>
                        <td>
                          <code style={{ background: "#f1f5f9", padding: "2px 6px", borderRadius: 6, fontSize: 12 }}>
                            {row.tool_name}
                          </code>
                        </td>
                        <td>
                          <span className="tag tag-slate">{row.owasp_code}</span>
                        </td>
                        <td>
                          <span className={`tag ${badgeClass}`}>{row.decision}</span>
                        </td>
                        <td style={{ color: "#334155" }}>{row.reason}</td>
                        <td style={{ color: "#64748b", whiteSpace: "nowrap" }}>{row.latency_ms} ms</td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}