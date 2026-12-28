import "dotenv/config";
import fs from "node:fs";
import path from "node:path";
import type { DashboardSnapshot } from "./dashboard.js";
import { OrbitGuardPolicyEngine } from "./policy.js";
import { StellarTestnetRail } from "./stellar.js";

async function verifySingleTx(
  rail: StellarTestnetRail,
  txHash: string,
  snapshot: DashboardSnapshot | null,
): Promise<boolean> {
  console.log(`\n  Querying Horizon for tx: ${txHash}`);
  const inspected = await rail.inspectTransaction(txHash);

  console.log(`  Status   : ${inspected.successful ? "SUCCESS" : "FAILED"}`);
  console.log(`  Ledger   : #${inspected.ledger} (${inspected.createdAt})`);
  console.log(`  Source   : ${inspected.sourceAccount}`);
  console.log(`  Fee      : ${inspected.feeChargedStroops} stroops`);
  console.log(`  Memo     : type=${inspected.memoType} hex=${inspected.memoHashHex ?? "NONE"}`);
  console.log(`  Explorer : ${inspected.explorerUrl}`);

  for (const [i, p] of inspected.payments.entries()) {
    console.log(`  Payment #${i + 1}: ${p.amount} ${p.asset} -> ${p.to}`);
  }

  const matchedRecord = snapshot?.auditLog.find((r) => r.txHash === txHash);
  if (matchedRecord && snapshot) {
    const engine = new OrbitGuardPolicyEngine(snapshot.policyState.policy);
    const recomputed = engine.computeReceiptHash(
      matchedRecord.request,
      matchedRecord.decision.reasonCode,
    );
    const matchesRecorded =
      recomputed.toLowerCase() === matchedRecord.decision.receiptHashHex.toLowerCase();
    const matchesOnChain =
      Boolean(inspected.memoHashHex) &&
      inspected.memoHashHex!.toLowerCase() === recomputed.toLowerCase();

    console.log("  --- Cryptographic Audit Receipt Check ---");
    console.log(`  Audit Index    : #${matchedRecord.index} (${matchedRecord.request.endpoint})`);
    console.log(`  Recomputed SHA : ${recomputed}`);
    console.log(`  On-Chain Memo  : ${inspected.memoHashHex ?? "NONE"}`);
    console.log(`  Local Match    : ${matchesRecorded ? "PASS" : "FAIL"}`);
    console.log(`  On-Chain Match : ${matchesOnChain ? "PASS (TAMPER-PROOF)" : "FAIL"}`);

    return inspected.successful && matchesRecorded && matchesOnChain;
  }

  console.log(
    "  Note: txHash not found in local artifacts/latest-run.json; verified on-chain Horizon status & memo only.",
  );
  return inspected.successful;
}

async function main() {
  const arg = process.argv[2];
  const snapshotPath = path.resolve(process.cwd(), "artifacts", "latest-run.json");
  let snapshot: DashboardSnapshot | null = null;
  if (fs.existsSync(snapshotPath)) {
    snapshot = JSON.parse(fs.readFileSync(snapshotPath, "utf-8")) as DashboardSnapshot;
  }

  const rail = new StellarTestnetRail();
  console.log("=== OrbitGuard On-Chain Receipt Verifier (Stellar Testnet) ===");

  if (arg === "--all") {
    const approvedTxs = (snapshot?.auditLog ?? []).filter(
      (r) => r.decision.allowed && Boolean(r.txHash),
    );
    if (!snapshot || approvedTxs.length === 0) {
      console.error("No approved transactions found in artifacts/latest-run.json.");
      process.exit(1);
    }

    let passed = 0;
    for (const row of approvedTxs) {
      const ok = await verifySingleTx(rail, row.txHash!, snapshot);
      if (!ok) {
        console.error(`FAILED verification for audit #${row.index} (${row.txHash})`);
        process.exit(1);
      }
      passed += 1;
    }

    const attackerBalance = await rail.getXlmBalance(snapshot.wallets.attackerPublicKey, 3);
    const attackerBaseline = snapshot.wallets.attackerStartXlm ?? snapshot.wallets.attackerEndXlm;
    const attackerDelta = attackerBalance - attackerBaseline;
    console.log("\n=== Full-Run On-Chain Summary ===");
    console.log(`  Verified Approved Txs : ${passed}/${approvedTxs.length} PASS (TAMPER-PROOF)`);
    console.log(`  Blocked Pre-Sign Calls: ${snapshot.policyState.blockedCount}`);
    console.log(
      `  Attacker Sink Balance : ${attackerBalance.toFixed(5)} XLM (delta vs baseline: ${attackerDelta >= 0 ? "+" : ""}${attackerDelta.toFixed(5)} XLM -> ZERO STOLEN)`,
    );
    if (Math.abs(attackerDelta) > 1e-6) {
      console.error("Unexpected balance change on attacker sink wallet.");
      process.exit(1);
    }
    return;
  }

  let txHash = arg && !arg.startsWith("--") ? arg.trim() : "";
  if (!txHash || arg === "--latest") {
    const firstApproved = snapshot?.auditLog.find((r) => r.decision.allowed && r.txHash);
    if (!firstApproved?.txHash) {
      console.error(
        "Usage: npm run verify -- <txHash> | --latest | --all",
      );
      process.exit(1);
    }
    txHash = firstApproved.txHash;
  }

  const ok = await verifySingleTx(rail, txHash, snapshot);
  if (!ok) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Verification failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
