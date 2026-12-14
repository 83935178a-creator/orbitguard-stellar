import "dotenv/config";
import fs from "node:fs";
import path from "node:path";
import type { DashboardSnapshot } from "./dashboard.js";
import { OrbitGuardPolicyEngine } from "./policy.js";
import { StellarTestnetRail } from "./stellar.js";

async function main() {
  const arg = process.argv[2];
  const snapshotPath = path.resolve(process.cwd(), "artifacts", "latest-run.json");
  let snapshot: DashboardSnapshot | null = null;
  if (fs.existsSync(snapshotPath)) {
    snapshot = JSON.parse(fs.readFileSync(snapshotPath, "utf-8")) as DashboardSnapshot;
  }

  let txHash = arg && !arg.startsWith("--") ? arg.trim() : "";
  if (!txHash || arg === "--latest") {
    const firstApproved = snapshot?.auditLog.find((r) => r.decision.allowed && r.txHash);
    if (!firstApproved?.txHash) {
      console.error(
        "Usage: npm run verify -- <txHash>   (or run `npm run demo:headless` first, then `npm run verify -- --latest`)",
      );
      process.exit(1);
    }
    txHash = firstApproved.txHash;
  }

  console.log("=== OrbitGuard On-Chain Receipt Verifier (Stellar Testnet) ===");
  console.log(`  Querying Horizon for tx: ${txHash}`);

  const rail = new StellarTestnetRail();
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

    console.log("\n=== Cryptographic Audit Receipt Check ===");
    console.log(`  Audit Index    : #${matchedRecord.index} (${matchedRecord.request.endpoint})`);
    console.log(`  Recomputed SHA : ${recomputed}`);
    console.log(`  On-Chain Memo  : ${inspected.memoHashHex ?? "NONE"}`);
    console.log(`  Local Match    : ${matchesRecorded ? "PASS" : "FAIL"}`);
    console.log(`  On-Chain Match : ${matchesOnChain ? "PASS (TAMPER-PROOF)" : "FAIL"}`);

    if (!inspected.successful || !matchesRecorded || !matchesOnChain) {
      process.exit(1);
    }
  } else {
    console.log(
      "\n  Note: txHash not found in local artifacts/latest-run.json; verified on-chain Horizon status & memo only.",
    );
    if (!inspected.successful) {
      process.exit(1);
    }
  }
}

main().catch((err) => {
  console.error("Verification failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
