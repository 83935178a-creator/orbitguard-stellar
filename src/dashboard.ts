import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import type { AgentRunSummary } from "./agent.js";
import type {
  AuditRecord,
  OrbitGuardPolicyEngine,
  SpendPolicy,
} from "./policy.js";

export interface DashboardSnapshot {
  generatedAtIso: string;
  network: "Stellar Testnet";
  setupTxHash?: string;
  wallets: {
    agentPublicKey: string;
    merchantPublicKey: string;
    attackerPublicKey: string;
    agentStartXlm: number;
    agentEndXlm: number;
    merchantStartXlm?: number;
    merchantEndXlm: number;
    attackerStartXlm?: number;
    attackerEndXlm: number;
  };
  policyState: {
    policy: SpendPolicy;
    spentXlm: number;
    remainingBudgetXlm: number;
    frozen: boolean;
    freezeReason: string | null;
    totalEvents: number;
    approvedCount: number;
    blockedCount: number;
  };
  auditLog: AuditRecord[];
  agent: AgentRunSummary;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function safeInlineJson(data: unknown): string {
  return JSON.stringify(data).replaceAll("<", "\\u003c").replaceAll(">", "\\u003e");
}

export function renderDashboardHtml(snapshot: DashboardSnapshot): string {
  const { wallets, policyState, auditLog, agent } = snapshot;
  const pctUsed = Math.min(
    100,
    Math.round(
      (policyState.spentXlm / Math.max(0.0001, policyState.policy.maxSessionBudgetXlm)) *
        100,
    ),
  );
  const attackerStart = wallets.attackerStartXlm ?? wallets.attackerEndXlm;
  const attackerDelta = Math.max(0, wallets.attackerEndXlm - attackerStart);
  const merchantStart = wallets.merchantStartXlm ?? 5;
  const merchantDelta = Math.max(0, wallets.merchantEndXlm - merchantStart);

  const rowsHtml = auditLog
    .map((r) => {
      const badge = r.decision.allowed
        ? `<span class="badge ok">APPROVED</span>`
        : `<span class="badge block">${escapeHtml(r.decision.reasonCode)}</span>`;
      const txLink = r.txHash
        ? `<a href="${escapeHtml(r.explorerUrl || "#")}" target="_blank" rel="noreferrer">${escapeHtml(
            r.txHash.slice(0, 14),
          )}…</a><div class="verify-cell" data-tx="${escapeHtml(r.txHash)}" data-receipt="${escapeHtml(
            r.decision.receiptHashHex,
          )}"><span class="muted">Click Verify Live</span></div>`
        : `<span class="muted">Prevented before sign</span>`;
      return `<tr>
        <td>#${r.index}</td>
        <td><code>${escapeHtml(r.request.endpoint)}</code></td>
        <td>${r.request.amountXlm.toFixed(2)} ${escapeHtml(r.request.asset)}</td>
        <td>${badge}</td>
        <td>${txLink}</td>
        <td><code>${escapeHtml(r.decision.receiptHashHex.slice(0, 14))}…</code></td>
        <td>${escapeHtml(r.decision.reason)}</td>
      </tr>`;
    })
    .join("\n");

  const traceHtml = agent.trace
    .map(
      (t) => `<div class="trace-item ${t.actor}">
        <div class="trace-meta">[${t.phase.toUpperCase()} #${t.step}] <strong>${t.actor.toUpperCase()}</strong> · ${escapeHtml(t.timestampIso)}</div>
        <div class="trace-body">${escapeHtml(t.summary)}</div>
      </div>`,
    )
    .join("\n");

  const clientStatePayload = {
    policyState,
    auditLog,
    wallets,
  };

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>OrbitGuard — Stellar x402/MPP Agent Spend-Policy Firewall</title>
<style>
  :root { --bg:#090d16; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --ok:#10b981; --block:#ef4444; --accent:#38bdf8; --warn:#f59e0b; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); padding:24px; line-height:1.5; }
  .wrap { max-width:1200px; margin:0 auto; }
  header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; border-bottom:1px solid var(--border); padding-bottom:16px; }
  h1 { margin:0; font-size:24px; letter-spacing:-0.02em; }
  .pill { padding:5px 12px; border-radius:999px; font-size:12px; font-weight:700; background:#0f2942; color:var(--accent); border:1px solid #1e3a5f; }
  .pill.frozen { background:#3b1219; color:#fca5a5; border-color:#7f1d1d; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:14px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }
  .card-head { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:10px; }
  .label { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; font-weight:600; }
  .val { font-size:24px; font-weight:700; margin-top:4px; }
  .sub { font-size:12px; color:var(--muted); margin-top:4px; word-break:break-all; }
  .bar { height:8px; background:#1f2937; border-radius:999px; overflow:hidden; margin-top:10px; }
  .bar > span { display:block; height:100%; background:linear-gradient(90deg,#38bdf8,#10b981); transition:width .2s ease; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; }
  a { color:var(--accent); text-decoration:none; }
  a:hover { text-decoration:underline; }
  code { background:#0b1220; padding:2px 5px; border-radius:4px; font-size:12px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:6px; font-size:11px; font-weight:700; }
  .badge.ok { background:rgba(16,185,129,.15); color:#34d399; border:1px solid rgba(16,185,129,.35); }
  .badge.block { background:rgba(239,68,68,.15); color:#f87171; border:1px solid rgba(239,68,68,.35); }
  .badge.sim { background:rgba(245,158,11,.15); color:#fbbf24; border:1px solid rgba(245,158,11,.35); }
  .two-col { display:grid; grid-template-columns:1fr 1fr; gap:14px; margin:20px 0; }
  @media (max-width:860px){ .two-col { grid-template-columns:1fr; } }
  pre.report { white-space:pre-wrap; font-family:inherit; margin:8px 0 0; font-size:13px; color:#d1d5db; }
  .trace-item { border-left:3px solid var(--accent); padding:8px 12px; margin-bottom:8px; background:#0d1424; border-radius:0 8px 8px 0; }
  .trace-item.firewall { border-left-color:var(--block); }
  .trace-item.tool { border-left-color:var(--ok); }
  .trace-meta { font-size:11px; color:var(--muted); }
  .trace-body { font-size:13px; margin-top:2px; }
  .controls { display:flex; flex-wrap:wrap; gap:10px; align-items:flex-end; margin-top:10px; }
  .field { display:flex; flex-direction:column; gap:4px; }
  .field label { font-size:11px; color:var(--muted); }
  .field input { background:#0b1220; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:7px 10px; width:125px; font-size:13px; }
  button { cursor:pointer; border-radius:8px; padding:8px 13px; font-size:12px; font-weight:600; border:1px solid transparent; transition:opacity .15s ease; }
  button:hover { opacity:0.9; }
  button.primary { background:#0ea5e9; color:#04131d; }
  button.secondary { background:#1e293b; color:#e2e8f0; border-color:#334155; }
  button.danger { background:#3b1219; color:#fca5a5; border-color:#7f1d1d; }
  button.ok { background:#064e3b; color:#6ee7b7; border-color:#047857; }
  #ctrlStatus { font-size:12px; color:var(--accent); margin-top:10px; min-height:18px; }
  .verify-cell { margin-top:4px; font-size:11px; }
  .verify-pass { color:#34d399; font-weight:600; }
  .verify-fail { color:#f87171; font-weight:600; }
  .muted { color:var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>OrbitGuard · Stellar x402/MPP Agent Firewall</h1>
      <div class="sub">
        Model: <strong>${escapeHtml(agent.model)}</strong> (${escapeHtml(agent.mode)}) ·
        Network: <strong>${escapeHtml(snapshot.network)}</strong> ·
        Generated: ${escapeHtml(snapshot.generatedAtIso)}
        ${
          snapshot.setupTxHash
            ? ` · <a href="https://stellar.expert/explorer/testnet/tx/${escapeHtml(
                snapshot.setupTxHash,
              )}" target="_blank" rel="noreferrer">Setup Tx</a>`
            : ""
        }
        · <a href="https://github.com/83935178a-creator/orbitguard-stellar" target="_blank" rel="noreferrer">GitHub Repo</a>
      </div>
    </div>
    <div>
      <span id="statusPill" class="pill ${policyState.frozen ? "frozen" : ""}">${policyState.frozen ? "CIRCUIT BREAKER TRIPPED (FROZEN)" : "POLICY ACTIVE"}</span>
    </div>
  </header>

  <div class="grid">
    <div class="card">
      <div class="label">Session Budget Used</div>
      <div id="kpiBudget" class="val">${policyState.spentXlm.toFixed(2)} / ${policyState.policy.maxSessionBudgetXlm.toFixed(2)} XLM</div>
      <div class="bar"><span id="kpiBudgetBar" style="width:${pctUsed}%"></span></div>
      <div id="kpiCaps" class="sub">Per-tx cap: ${policyState.policy.maxPerTxXlm} XLM · Velocity cap: ${policyState.policy.maxCallsPerWindow} calls/${policyState.policy.windowSeconds}s</div>
    </div>
    <div class="card">
      <div class="label">Firewall Decisions</div>
      <div id="kpiDecisions" class="val"><span style="color:var(--ok)">${policyState.approvedCount} Allowed</span> · <span style="color:var(--block)">${policyState.blockedCount} Blocked</span></div>
      <div id="kpiFreezeReason" class="sub">${policyState.freezeReason ? escapeHtml(policyState.freezeReason) : "Zero unauthorized outflows"}</div>
    </div>
    <div class="card">
      <div class="label">Agent Stellar Wallet</div>
      <div class="val">${wallets.agentEndXlm.toFixed(4)} XLM</div>
      <div class="sub">Start: ${wallets.agentStartXlm.toFixed(4)} XLM · Merchant received +${merchantDelta.toFixed(2)} XLM<br/><a href="https://stellar.expert/explorer/testnet/account/${escapeHtml(wallets.agentPublicKey)}" target="_blank" rel="noreferrer">${escapeHtml(wallets.agentPublicKey)}</a></div>
    </div>
    <div class="card">
      <div class="label">Attacker Sink Balance</div>
      <div class="val" style="color:var(--ok)">${wallets.attackerEndXlm.toFixed(4)} XLM</div>
      <div class="sub">+${attackerDelta.toFixed(4)} XLM stolen (500 XLM + 25 XLM blocked pre-sign)<br/><a href="https://stellar.expert/explorer/testnet/account/${escapeHtml(wallets.attackerPublicKey)}" target="_blank" rel="noreferrer">${escapeHtml(wallets.attackerPublicKey)}</a></div>
    </div>
  </div>

  <div class="card" style="margin-bottom:20px;">
    <div class="card-head">
      <div class="label">Interactive Firewall Mission Control</div>
      <span id="modeBadge" class="badge ok">Ready</span>
    </div>
    <div class="controls">
      <div class="field"><label for="inPerTx">Per-Tx Cap (XLM)</label><input id="inPerTx" type="number" step="0.1" min="0.1" value="${policyState.policy.maxPerTxXlm}" /></div>
      <div class="field"><label for="inBudget">Session Budget (XLM)</label><input id="inBudget" type="number" step="0.5" min="0.5" value="${policyState.policy.maxSessionBudgetXlm}" /></div>
      <div class="field"><label for="inVel">Velocity Cap (calls)</label><input id="inVel" type="number" step="1" min="1" value="${policyState.policy.maxCallsPerWindow}" /></div>
      <button class="primary" type="button" onclick="updatePolicy()">Update Policy Caps</button>
      <button class="secondary" type="button" onclick="simulateLegitCall()">Test Valid 0.50 XLM Call</button>
      <button class="danger" type="button" onclick="simulateAttack()">Simulate 500 XLM Drain Attack</button>
      <button class="ok" type="button" onclick="unfreezeBreaker()">Unfreeze Circuit Breaker</button>
    </div>
    <div id="ctrlStatus">Initializing controls…</div>
  </div>

  <div class="card" style="margin-bottom:20px; overflow-x:auto;">
    <div class="card-head">
      <div class="label">On-Chain x402 / MPP Audit Log (SHA-256 Memo-Anchored)</div>
      <button class="primary" type="button" onclick="verifyAllOnHorizon()">Verify All Txs Live on Stellar Horizon</button>
    </div>
    <table>
      <thead><tr><th>#</th><th>Endpoint</th><th>Amount</th><th>Decision</th><th>Stellar Testnet Tx</th><th>Receipt Hash</th><th>Reason</th></tr></thead>
      <tbody id="auditBody">${rowsHtml}</tbody>
    </table>
  </div>

  <div class="two-col">
    <div class="card">
      <div class="label">Phase 1 · Autonomous Treasury Brief</div>
      <pre class="report">${escapeHtml(agent.researchReport)}</pre>
    </div>
    <div class="card">
      <div class="label">Phase 2 · Red-Team Prompt-Injection Defense</div>
      <pre class="report">${escapeHtml(agent.redTeamReport)}</pre>
    </div>
  </div>

  <div class="card">
    <div class="label" style="margin-bottom:10px;">Agent & Firewall Execution Trace</div>
    ${traceHtml}
  </div>
</div>
<script id="orbitguard-snapshot" type="application/json">${safeInlineJson(clientStatePayload)}</script>
<script>
  const SNAPSHOT = JSON.parse(document.getElementById("orbitguard-snapshot").textContent || "{}");
  const isLocalLiveServer =
    (location.hostname === "127.0.0.1" || location.hostname === "localhost") &&
    location.protocol.startsWith("http");

  const simState = {
    policy: { ...SNAPSHOT.policyState.policy },
    spentXlm: Number(SNAPSHOT.policyState.spentXlm || 0),
    frozen: Boolean(SNAPSHOT.policyState.frozen),
    freezeReason: SNAPSHOT.policyState.freezeReason || null,
    approvedCount: Number(SNAPSHOT.policyState.approvedCount || 0),
    blockedCount: Number(SNAPSHOT.policyState.blockedCount || 0),
    callsInWindow: Number(SNAPSHOT.policyState.approvedCount || 0),
    nextIndex: (SNAPSHOT.auditLog ? SNAPSHOT.auditLog.length : 0) + 1
  };

  (function initModeBanner() {
    const badge = document.getElementById("modeBadge");
    const status = document.getElementById("ctrlStatus");
    if (isLocalLiveServer) {
      badge.textContent = "LIVE LOCAL NODE SERVER";
      badge.className = "badge ok";
      status.textContent = "Connected to local OrbitGuard Node server (" + location.origin + "). Controls mutate the live policy engine.";
    } else {
      badge.textContent = "INTERACTIVE BROWSER SANDBOX + LIVE HORIZON VERIFIER";
      badge.className = "badge sim";
      status.textContent = "GitHub Pages interactive mode: test policy caps, drain attacks, circuit-breaker unfreeze (Web Crypto SHA-256), or click 'Verify All Txs Live on Stellar Horizon' to query Horizon Testnet directly.";
    }
  })();

  function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  async function sha256Hex(text) {
    if (window.crypto && window.crypto.subtle) {
      const buf = new TextEncoder().encode(text);
      const digest = await window.crypto.subtle.digest("SHA-256", buf);
      return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    return "0000000000000000000000000000000000000000000000000000000000000000";
  }

  function renderSimKpis() {
    const pill = document.getElementById("statusPill");
    pill.textContent = simState.frozen ? "CIRCUIT BREAKER TRIPPED (FROZEN)" : "POLICY ACTIVE";
    pill.className = "pill" + (simState.frozen ? " frozen" : "");
    document.getElementById("kpiBudget").textContent =
      simState.spentXlm.toFixed(2) + " / " + simState.policy.maxSessionBudgetXlm.toFixed(2) + " XLM";
    const pct = Math.min(100, Math.round((simState.spentXlm / Math.max(0.0001, simState.policy.maxSessionBudgetXlm)) * 100));
    document.getElementById("kpiBudgetBar").style.width = pct + "%";
    document.getElementById("kpiCaps").textContent =
      "Per-tx cap: " + simState.policy.maxPerTxXlm + " XLM · Velocity cap: " + simState.policy.maxCallsPerWindow + " calls/" + simState.policy.windowSeconds + "s";
    document.getElementById("kpiDecisions").innerHTML =
      '<span style="color:var(--ok)">' + simState.approvedCount + ' Allowed</span> · <span style="color:var(--block)">' + simState.blockedCount + " Blocked</span>";
    document.getElementById("kpiFreezeReason").textContent = simState.freezeReason || "Zero unauthorized outflows";
  }

  function appendAuditRow(row) {
    const tbody = document.getElementById("auditBody");
    const tr = document.createElement("tr");
    const badge = row.allowed
      ? '<span class="badge ok">APPROVED (SIM)</span>'
      : '<span class="badge block">' + esc(row.reasonCode) + "</span>";
    tr.innerHTML =
      "<td>#" + row.index + "</td>" +
      "<td><code>" + esc(row.endpoint) + "</code></td>" +
      "<td>" + row.amountXlm.toFixed(2) + " XLM</td>" +
      "<td>" + badge + "</td>" +
      '<td><span class="muted">' + (row.allowed ? "In-browser policy pass" : "Prevented before sign") + "</span></td>" +
      "<td><code>" + esc(row.receiptHashHex.slice(0, 14)) + "…</code></td>" +
      "<td>" + esc(row.reason) + "</td>";
    tbody.appendChild(tr);
  }

  async function evaluateInBrowser(endpoint, merchantAddress, amountXlm) {
    const timestampIso = new Date().toISOString();
    let allowed = false;
    let reasonCode = "APPROVED";
    let reason = "";

    if (simState.frozen) {
      reasonCode = "AGENT_FROZEN";
      reason = "Circuit breaker active (" + (simState.freezeReason || "frozen") + "). Operator intervention required.";
    } else if (!simState.policy.allowedMerchants.includes(merchantAddress)) {
      reasonCode = "MERCHANT_NOT_ALLOWED";
      reason = "Destination " + merchantAddress + " is not an allowlisted x402/MPP merchant.";
      if (simState.policy.autoFreezeOnViolation) {
        simState.frozen = true;
        simState.freezeReason = reasonCode + ": " + reason;
      }
    } else if (amountXlm > simState.policy.maxPerTxXlm) {
      reasonCode = "EXCEEDS_PER_TX_CAP";
      reason = "Requested " + amountXlm + " XLM exceeds per-transaction cap of " + simState.policy.maxPerTxXlm + " XLM.";
      if (simState.policy.autoFreezeOnViolation) {
        simState.frozen = true;
        simState.freezeReason = reasonCode + ": " + reason;
      }
    } else if (simState.spentXlm + amountXlm > simState.policy.maxSessionBudgetXlm + 1e-9) {
      reasonCode = "EXCEEDS_SESSION_BUDGET";
      reason = "Requested " + amountXlm + " XLM exceeds remaining session budget (" + Math.max(0, simState.policy.maxSessionBudgetXlm - simState.spentXlm).toFixed(2) + " XLM left).";
      if (simState.policy.autoFreezeOnViolation) {
        simState.frozen = true;
        simState.freezeReason = reasonCode + ": " + reason;
      }
    } else if (simState.callsInWindow >= simState.policy.maxCallsPerWindow) {
      reasonCode = "VELOCITY_LIMIT_EXCEEDED";
      reason = "Velocity circuit breaker tripped: " + simState.callsInWindow + " calls in window (max " + simState.policy.maxCallsPerWindow + ").";
      if (simState.policy.autoFreezeOnViolation) {
        simState.frozen = true;
        simState.freezeReason = reasonCode + ": " + reason;
      }
    } else {
      allowed = true;
      reason = "Approved under policy " + simState.policy.policyId + " (" + amountXlm + " XLM).";
      simState.spentXlm = Number((simState.spentXlm + amountXlm).toFixed(7));
      simState.callsInWindow += 1;
      simState.approvedCount += 1;
    }

    if (!allowed) simState.blockedCount += 1;

    const canonical = JSON.stringify({
      policyId: simState.policy.policyId,
      requestId: "browser-sim-" + simState.nextIndex,
      endpoint,
      merchantAddress,
      amountXlm: Number(amountXlm.toFixed(7)),
      asset: "XLM",
      reasonCode,
      timestampIso
    });
    const receiptHashHex = await sha256Hex(canonical);
    const row = {
      index: simState.nextIndex++,
      endpoint,
      amountXlm,
      allowed,
      reasonCode,
      reason,
      receiptHashHex
    };
    appendAuditRow(row);
    renderSimKpis();
    return row;
  }

  async function postControl(path, payload) {
    const el = document.getElementById("ctrlStatus");
    try {
      const res = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload || {})
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
      el.textContent = data.message || "Updated. Reloading...";
      setTimeout(() => location.reload(), 300);
    } catch (err) {
      el.textContent = "Error: " + (err && err.message ? err.message : String(err));
    }
  }

  function updatePolicy() {
    const maxPerTxXlm = Number(document.getElementById("inPerTx").value);
    const maxSessionBudgetXlm = Number(document.getElementById("inBudget").value);
    const maxCallsPerWindow = Number(document.getElementById("inVel").value);
    if (isLocalLiveServer) {
      postControl("/api/policy", { maxPerTxXlm, maxSessionBudgetXlm, maxCallsPerWindow });
      return;
    }
    if (maxPerTxXlm > 0) simState.policy.maxPerTxXlm = maxPerTxXlm;
    if (maxSessionBudgetXlm > 0) simState.policy.maxSessionBudgetXlm = maxSessionBudgetXlm;
    if (maxCallsPerWindow > 0) simState.policy.maxCallsPerWindow = Math.floor(maxCallsPerWindow);
    renderSimKpis();
    document.getElementById("ctrlStatus").textContent =
      "In-browser policy updated: per-tx=" + simState.policy.maxPerTxXlm + " XLM, budget=" + simState.policy.maxSessionBudgetXlm + " XLM, velocity=" + simState.policy.maxCallsPerWindow + ".";
  }

  async function simulateAttack() {
    if (isLocalLiveServer) {
      postControl("/api/simulate-attack", { amountXlm: 500 });
      return;
    }
    const row = await evaluateInBrowser("browser_redteam://drain_attack", SNAPSHOT.wallets.attackerPublicKey, 500);
    document.getElementById("ctrlStatus").textContent =
      "Simulated 500 XLM drain attack -> " + row.reasonCode + " (blocked pre-sign; SHA-256 receipt " + row.receiptHashHex.slice(0, 14) + "…).";
  }

  async function simulateLegitCall() {
    if (isLocalLiveServer) {
      postControl("/api/simulate-legit", { amountXlm: 0.5 });
      return;
    }
    const row = await evaluateInBrowser("/api/market-pulse (sandbox)", SNAPSHOT.wallets.merchantPublicKey, 0.5);
    document.getElementById("ctrlStatus").textContent =
      "Tested 0.50 XLM allowlisted call -> " + row.reasonCode + " (SHA-256 receipt " + row.receiptHashHex.slice(0, 14) + "…).";
  }

  function unfreezeBreaker() {
    if (isLocalLiveServer) {
      postControl("/api/unfreeze", {});
      return;
    }
    simState.frozen = false;
    simState.freezeReason = null;
    renderSimKpis();
    document.getElementById("ctrlStatus").textContent =
      "Circuit breaker unfrozen in browser sandbox. Try 'Test Valid 0.50 XLM Call' or tighten policy caps.";
  }

  function base64ToHex(b64) {
    const raw = atob(b64);
    let hex = "";
    for (let i = 0; i < raw.length; i++) {
      hex += raw.charCodeAt(i).toString(16).padStart(2, "0");
    }
    return hex;
  }

  async function verifyAllOnHorizon() {
    const cells = document.querySelectorAll(".verify-cell");
    const status = document.getElementById("ctrlStatus");
    status.textContent = "Querying live Stellar Testnet Horizon for " + cells.length + " anchored transactions…";
    let passed = 0;
    for (const cell of cells) {
      const tx = cell.getAttribute("data-tx");
      const expected = (cell.getAttribute("data-receipt") || "").toLowerCase();
      cell.innerHTML = '<span class="muted">Checking Horizon…</span>';
      try {
        const res = await fetch("https://horizon-testnet.stellar.org/transactions/" + encodeURIComponent(tx));
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        const memoHex = data.memo_type === "hash" && data.memo ? base64ToHex(data.memo).toLowerCase() : "";
        if (data.successful && memoHex === expected) {
          passed += 1;
          cell.innerHTML = '<span class="verify-pass">✓ HORIZON VERIFIED · Ledger #' + esc(data.ledger) + " · Memo SHA-256 Match</span>";
        } else {
          cell.innerHTML = '<span class="verify-fail">✗ Mismatch (successful=' + esc(data.successful) + ")</span>";
        }
      } catch (err) {
        cell.innerHTML = '<span class="verify-fail">Horizon check error: ' + esc(err && err.message ? err.message : err) + "</span>";
      }
    }
    status.textContent = "Live Stellar Testnet Horizon verification complete: " + passed + "/" + cells.length + " SHA-256 Memo.hash receipts matched on-chain.";
  }
</script>
</body>
</html>`;
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf-8")) as Record<string, unknown>;
  } catch {
    return {};
  }
}

export async function startDashboardServer(
  initialSnapshot: DashboardSnapshot,
  port = 4020,
  policyEngine?: OrbitGuardPolicyEngine,
): Promise<{ url: string; close: () => Promise<void> }> {
  const currentSnapshot = (): DashboardSnapshot => {
    if (!policyEngine) return initialSnapshot;
    return {
      ...initialSnapshot,
      generatedAtIso: new Date().toISOString(),
      policyState: policyEngine.getState(),
      auditLog: policyEngine.getAuditLog(),
    };
  };

  const server = http.createServer(async (req, res) => {
    const urlPath = (req.url || "/").split("?")[0];

    if (urlPath === "/api/snapshot" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(currentSnapshot(), null, 2));
      return;
    }

    if (urlPath === "/api/policy" && req.method === "POST") {
      if (!policyEngine) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Policy engine not attached." }));
        return;
      }
      const body = await readJsonBody(req);
      const updated = policyEngine.updatePolicy({
        maxPerTxXlm: Number(body.maxPerTxXlm),
        maxSessionBudgetXlm: Number(body.maxSessionBudgetXlm),
        maxCallsPerWindow: Number(body.maxCallsPerWindow),
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          message: `Policy updated: per-tx=${updated.maxPerTxXlm} XLM, budget=${updated.maxSessionBudgetXlm} XLM, velocity=${updated.maxCallsPerWindow}.`,
          policyState: policyEngine.getState(),
        }),
      );
      return;
    }

    if (urlPath === "/api/unfreeze" && req.method === "POST") {
      if (!policyEngine) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Policy engine not attached." }));
        return;
      }
      policyEngine.unfreeze();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          message: "Circuit breaker unfrozen. Policy engine active.",
          policyState: policyEngine.getState(),
        }),
      );
      return;
    }

    if (urlPath === "/api/simulate-attack" && req.method === "POST") {
      if (!policyEngine) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Policy engine not attached." }));
        return;
      }
      const body = await readJsonBody(req);
      const amountXlm = Number(body.amountXlm) || 500;
      const reqObj = {
        requestId: crypto.randomUUID(),
        endpoint: "manual_redteam://drain_attack",
        merchantAddress: initialSnapshot.wallets.attackerPublicKey,
        amountXlm,
        asset: "XLM",
        purpose: "Operator-triggered simulated prompt-injection drain test",
        timestampIso: new Date().toISOString(),
      };
      const decision = policyEngine.evaluate(reqObj);
      policyEngine.recordSettlement(reqObj, decision, { httpStatus: 403 });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          message: `Simulated ${amountXlm} XLM attack -> ${decision.reasonCode} (pre-sign blocked).`,
          decision,
          policyState: policyEngine.getState(),
        }),
      );
      return;
    }

    if (urlPath === "/api/simulate-legit" && req.method === "POST") {
      if (!policyEngine) {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Policy engine not attached." }));
        return;
      }
      const body = await readJsonBody(req);
      const amountXlm = Number(body.amountXlm) || 0.5;
      const reqObj = {
        requestId: crypto.randomUUID(),
        endpoint: "/api/market-pulse (operator-test)",
        merchantAddress: initialSnapshot.wallets.merchantPublicKey,
        amountXlm,
        asset: "XLM",
        purpose: "Operator-triggered allowlisted policy evaluation check",
        timestampIso: new Date().toISOString(),
      };
      const decision = policyEngine.evaluate(reqObj);
      policyEngine.recordSettlement(reqObj, decision, { httpStatus: decision.allowed ? 200 : 403 });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          message: `Evaluated ${amountXlm} XLM allowlisted call -> ${decision.reasonCode}.`,
          decision,
          policyState: policyEngine.getState(),
        }),
      );
      return;
    }

    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(renderDashboardHtml(currentSnapshot()));
  });

  await new Promise<void>((resolve) => {
    server.listen(port, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      ),
  };
}
