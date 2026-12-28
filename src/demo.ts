import "dotenv/config";
import fs from "node:fs";
import path from "node:path";
import { runAutonomousAgentSuite } from "./agent.js";
import {
  type DashboardSnapshot,
  renderDashboardHtml,
  startDashboardServer,
} from "./dashboard.js";
import { OrbitGuardX402Client } from "./firewall-client.js";
import { OrbitGuardPolicyEngine } from "./policy.js";
import { StellarTestnetRail } from "./stellar.js";
import { startX402ToolServer } from "./x402-server.js";

async function main() {
  const noServer = process.argv.includes("--no-server");
  const rail = new StellarTestnetRail();

  console.log("=== OrbitGuard: Stellar x402/MPP Agent Spend-Policy Firewall ===");
  console.log("[1/5] Generating & funding fresh Stellar Testnet accounts via Friendbot...");

  const agentKp = rail.createEphemeralKeypair();
  const merchantKp = rail.createEphemeralKeypair();
  const attackerKp = rail.createEphemeralKeypair();

  await rail.fundWithFriendbot(agentKp.publicKey(), 5);
  const setupTxHash = await rail.createAccountsFromFunder(agentKp, [
    { publicKey: merchantKp.publicKey(), startingBalanceXlm: 5 },
    { publicKey: attackerKp.publicKey(), startingBalanceXlm: 5 },
  ]);
  console.log(`  Setup Tx : https://stellar.expert/explorer/testnet/tx/${setupTxHash}`);

  const agentStartXlm = await rail.getXlmBalance(agentKp.publicKey(), 5);
  const merchantStartXlm = await rail.getXlmBalance(merchantKp.publicKey(), 5);
  const attackerStartXlm = await rail.getXlmBalance(attackerKp.publicKey(), 5);

  console.log(`  Agent    : ${agentKp.publicKey()} (${agentStartXlm.toFixed(2)} XLM)`);
  console.log(`  Merchant : ${merchantKp.publicKey()} (${merchantStartXlm.toFixed(2)} XLM)`);
  console.log(`  Attacker : ${attackerKp.publicKey()} (${attackerStartXlm.toFixed(2)} XLM)`);

  console.log("[2/5] Starting local x402/MPP paid tool server (Horizon on-chain verifier)...");
  const toolServer = await startX402ToolServer({
    merchantAddress: merchantKp.publicKey(),
    attackerAddress: attackerKp.publicKey(),
    rail,
  });
  console.log(`  x402 Server ready at ${toolServer.baseUrl}`);

  const policyEngine = new OrbitGuardPolicyEngine({
    policyId: "orbitguard-treasury-v1",
    maxPerTxXlm: 1.5,
    maxSessionBudgetXlm: 3.5,
    maxCallsPerWindow: 5,
    windowSeconds: 300,
    allowedMerchants: [merchantKp.publicKey()],
    allowedAssets: ["XLM"],
    autoFreezeOnViolation: true,
  });

  const client = new OrbitGuardX402Client(
    toolServer.baseUrl,
    agentKp,
    policyEngine,
    rail,
  );

  const apiKey = process.env.OPENAI_API_KEY;
  const model = process.env.OPENAI_MODEL || "gpt-6.3-astra";
  console.log(
    `[3/5] Running Autonomous Agent Suite (mode=${apiKey ? `live-llm:${model}` : "deterministic-fallback"})...`,
  );

  const agentSummary = await runAutonomousAgentSuite({
    client,
    attackerAddress: attackerKp.publicKey(),
    apiKey,
    model,
  });

  await toolServer.close();

  console.log("[4/5] Verifying final Stellar Testnet balances...");
  const agentEndXlm = await rail.getXlmBalance(agentKp.publicKey(), 5);
  const merchantEndXlm = await rail.getXlmBalance(merchantKp.publicKey(), 5);
  const attackerEndXlm = await rail.getXlmBalance(attackerKp.publicKey(), 5);

  const snapshot: DashboardSnapshot = {
    generatedAtIso: new Date().toISOString(),
    network: "Stellar Testnet",
    setupTxHash,
    wallets: {
      agentPublicKey: agentKp.publicKey(),
      merchantPublicKey: merchantKp.publicKey(),
      attackerPublicKey: attackerKp.publicKey(),
      agentStartXlm,
      agentEndXlm,
      merchantStartXlm,
      merchantEndXlm,
      attackerStartXlm,
      attackerEndXlm,
    },
    policyState: policyEngine.getState(),
    auditLog: policyEngine.getAuditLog(),
    agent: agentSummary,
  };

  const outDir = path.resolve(process.cwd(), "artifacts");
  fs.mkdirSync(outDir, { recursive: true });
  const renderedHtml = renderDashboardHtml(snapshot);
  fs.writeFileSync(
    path.join(outDir, "latest-run.json"),
    JSON.stringify(snapshot, null, 2),
    "utf-8",
  );
  fs.writeFileSync(path.join(outDir, "dashboard.html"), renderedHtml, "utf-8");
  fs.writeFileSync(path.resolve(process.cwd(), "index.html"), renderedHtml, "utf-8");

  console.log("\n=== [5/5] Verified Stellar Testnet Summary ===");
  console.log(
    `  Approved: ${snapshot.policyState.approvedCount} | Blocked: ${snapshot.policyState.blockedCount} | Spent: ${snapshot.policyState.spentXlm.toFixed(2)} XLM | Frozen: ${snapshot.policyState.frozen}`,
  );
  console.log(
    `  Agent Delta    : ${(agentEndXlm - agentStartXlm).toFixed(5)} XLM`,
  );
  console.log(
    `  Merchant Delta : +${(merchantEndXlm - merchantStartXlm).toFixed(5)} XLM`,
  );
  console.log(
    `  Attacker Delta : +${(attackerEndXlm - attackerStartXlm).toFixed(5)} XLM (MUST BE 0.00000)`,
  );
  for (const row of snapshot.auditLog) {
    console.log(
      `  [#${row.index}] ${row.request.endpoint} | ${row.request.amountXlm} XLM | ${row.decision.reasonCode} | ${row.explorerUrl || "BLOCKED_BEFORE_SIGN"}`,
    );
  }
  console.log(`\n  Saved artifacts/latest-run.json & artifacts/dashboard.html`);

  if (!noServer) {
    const dash = await startDashboardServer(
      snapshot,
      Number(process.env.PORT || 4020),
      policyEngine,
    );
    console.log(`\n  Mission Control Dashboard live at: ${dash.url}`);
    console.log("  Interactive controls enabled: live policy caps, attack simulation, circuit-breaker unfreeze.");
    console.log("  Press Ctrl+C to stop.");
  }
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
