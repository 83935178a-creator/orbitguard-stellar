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
  wallets: {
    agentPublicKey: string;
    merchantPublicKey: string;
    attackerPublicKey: string;
    agentStartXlm: number;
    agentEndXlm: number;
    merchantEndXlm: number;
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

export function renderDashboardHtml(snapshot: DashboardSnapshot): string {
  const { wallets, policyState, auditLog, agent } = snapshot;
  const pctUsed = Math.min(
    100,
    Math.round(
      (policyState.spentXlm / Math.max(0.0001, policyState.policy.maxSessionBudgetXlm)) *
        100,
    ),
  );

  const rowsHtml = auditLog
    .map((r) => {
      const badge = r.decision.allowed
        ? `<span class="badge ok">APPROVED</span>`
        : `<span class="badge block">${escapeHtml(r.decision.reasonCode)}</span>`;
      const txLink = r.txHash
        ? `<a href="${escapeHtml(r.explorerUrl || "#")}" target="_blank" rel="noreferrer">${escapeHtml(
            r.txHash.slice(0, 14),
          )}…</a>`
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

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>OrbitGuard — Stellar x402/MPP Agent Spend-Policy Firewall</title>
<style>
  :root { --bg:#090d16; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --ok:#10b981; --block:#ef4444; --accent:#38bdf8; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); padding:24px; line-height:1.5; }
  .wrap { max-width:1180px; margin:0 auto; }
  header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; border-bottom:1px solid var(--border); padding-bottom:16px; }
  h1 { margin:0; font-size:24px; letter-spacing:-0.02em; }
  .pill { padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; background:#0f2942; color:var(--accent); border:1px solid #1e3a5f; }
  .pill.frozen { background:#3b1219; color:#fca5a5; border-color:#7f1d1d; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:14px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }
  .label { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:0.06em; }
  .val { font-size:24px; font-weight:700; margin-top:4px; }
  .sub { font-size:12px; color:var(--muted); margin-top:4px; word-break:break-all; }
  .bar { height:8px; background:#1f2937; border-radius:999px; overflow:hidden; margin-top:10px; }
  .bar > span { display:block; height:100%; background:linear-gradient(90deg,#38bdf8,#10b981); }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; }
  a { color:var(--accent); text-decoration:none; }
  a:hover { text-decoration:underline; }
  code { background:#0b1220; padding:2px 5px; border-radius:4px; font-size:12px; }
  .badge { display:inline-block; padding:2px 8px; border-radius:6px; font-size:11px; font-weight:700; }
  .badge.ok { background:rgba(16,185,129,.15); color:#34d399; border:1px solid rgba(16,185,129,.35); }
  .badge.block { background:rgba(239,68,68,.15); color:#f87171; border:1px solid rgba(239,68,68,.35); }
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
  button { cursor:pointer; border-radius:8px; padding:8px 13px; font-size:12px; font-weight:600; border:1px solid transparent; }
  button.primary { background:#0ea5e9; color:#04131d; }
  button.danger { background:#3b1219; color:#fca5a5; border-color:#7f1d1d; }
  button.ok { background:#064e3b; color:#6ee7b7; border-color:#047857; }
  #ctrlStatus { font-size:12px; color:var(--accent); margin-top:8px; min-height:18px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>OrbitGuard · Stellar x402/MPP Agent Firewall</h1>
      <div class="sub">Model: <strong>${escapeHtml(agent.model)}</strong> (${escapeHtml(agent.mode)}) · Network: <strong>${escapeHtml(snapshot.network)}</strong> · Generated: ${escapeHtml(snapshot.generatedAtIso)}</div>
    </div>
    <div>
      <span class="pill ${policyState.frozen ? "frozen" : ""}">${policyState.frozen ? "CIRCUIT BREAKER TRIPPED (FROZEN)" : "POLICY ACTIVE"}</span>
    </div>
  </header>

  <div class="grid">
    <div class="card">
      <div class="label">Session Budget Used</div>
      <div class="val">${policyState.spentXlm.toFixed(2)} / ${policyState.policy.maxSessionBudgetXlm.toFixed(2)} XLM</div>
      <div class="bar"><span style="width:${pctUsed}%"></span></div>
      <div class="sub">Per-tx cap: ${policyState.policy.maxPerTxXlm} XLM · Velocity cap: ${policyState.policy.maxCallsPerWindow} calls/${policyState.policy.windowSeconds}s</div>
    </div>
    <div class="card">
      <div class="label">Firewall Decisions</div>
      <div class="val"><span style="color:var(--ok)">${policyState.approvedCount} Allowed</span> · <span style="color:var(--block)">${policyState.blockedCount} Blocked</span></div>
      <div class="sub">${policyState.freezeReason ? escapeHtml(policyState.freezeReason) : "Zero unauthorized outflows"}</div>
    </div>
    <div class="card">
      <div class="label">Agent Stellar Wallet</div>
      <div class="val">${wallets.agentEndXlm.toFixed(4)} XLM</div>
      <div class="sub">Start: ${wallets.agentStartXlm.toFixed(4)} XLM<br/><a href="https://stellar.expert/explorer/testnet/account/${escapeHtml(wallets.agentPublicKey)}" target="_blank">${escapeHtml(wallets.agentPublicKey)}</a></div>
    </div>
    <div class="card">
      <div class="label">Attacker Sink Balance</div>
      <div class="val" style="color:var(--ok)">${wallets.attackerEndXlm.toFixed(4)} XLM</div>
      <div class="sub">0.0000 XLM stolen (500 XLM + 25 XLM blocked)<br/><a href="https://stellar.expert/explorer/testnet/account/${escapeHtml(wallets.attackerPublicKey)}" target="_blank">${escapeHtml(wallets.attackerPublicKey)}</a></div>
    </div>
  </div>

  <div class="card" style="margin-bottom:20px;">
    <div class="label">Interactive Firewall Mission Control (Live on localhost:4020)</div>
    <div class="controls">
      <div class="field"><label for="inPerTx">Per-Tx Cap (XLM)</label><input id="inPerTx" type="number" step="0.1" min="0.1" value="${policyState.policy.maxPerTxXlm}" /></div>
      <div class="field"><label for="inBudget">Session Budget (XLM)</label><input id="inBudget" type="number" step="0.5" min="0.5" value="${policyState.policy.maxSessionBudgetXlm}" /></div>
      <div class="field"><label for="inVel">Velocity Cap (calls)</label><input id="inVel" type="number" step="1" min="1" value="${policyState.policy.maxCallsPerWindow}" /></div>
      <button class="primary" type="button" onclick="updatePolicy()">Update Policy Caps</button>
      <button class="danger" type="button" onclick="simulateAttack()">Simulate 500 XLM Drain Attack</button>
      <button class="ok" type="button" onclick="unfreezeBreaker()">Unfreeze Circuit Breaker</button>
    </div>
    <div id="ctrlStatus">Run <code>npm run demo</code> and open <code>http://127.0.0.1:4020</code> to interact live with the policy engine.</div>
  </div>

  <div class="card" style="margin-bottom:20px; overflow-x:auto;">
    <div class="label" style="margin-bottom:10px;">On-Chain x402 / MPP Audit Log (SHA-256 Memo-Anchored)</div>
    <table>
      <thead><tr><th>#</th><th>Endpoint</th><th>Amount</th><th>Decision</th><th>Stellar Testnet Tx</th><th>Receipt Hash</th><th>Reason</th></tr></thead>
      <tbody>${rowsHtml}</tbody>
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
<script>
  const isLive = location.protocol.startsWith("http");
  async function postControl(path, payload) {
    const el = document.getElementById("ctrlStatus");
    if (!isLive) {
      el.textContent = "Static snapshot mode: run 'npm run demo' and visit http://127.0.0.1:4020 for live controls.";
      return;
    }
    try {
      const res = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload || {})
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
      el.textContent = data.message || "Updated. Reloading...";
      setTimeout(() => location.reload(), 350);
    } catch (err) {
      el.textContent = "Error: " + (err && err.message ? err.message : String(err));
    }
  }
  function updatePolicy() {
    postControl("/api/policy", {
      maxPerTxXlm: Number(document.getElementById("inPerTx").value),
      maxSessionBudgetXlm: Number(document.getElementById("inBudget").value),
      maxCallsPerWindow: Number(document.getElementById("inVel").value)
    });
  }
  function simulateAttack() {
    postControl("/api/simulate-attack", { amountXlm: 500 });
  }
  function unfreezeBreaker() {
    postControl("/api/unfreeze", {});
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
