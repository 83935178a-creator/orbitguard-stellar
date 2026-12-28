import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it } from "node:test";
import { Keypair } from "@stellar/stellar-sdk";
import { renderDashboardHtml, type DashboardSnapshot } from "../src/dashboard.js";
import { OrbitGuardX402Client, type SettlementRailAdapter } from "../src/firewall-client.js";
import { OrbitGuardPolicyEngine } from "../src/policy.js";
import { startX402ToolServer, type X402RailAdapter } from "../src/x402-server.js";

describe("OrbitGuard x402 Server + Pre-Sign Firewall Integration", () => {
  it("completes HTTP 402 -> pre-sign approve -> Memo.hash verify -> HTTP 200 and blocks replay with HTTP 409", async () => {
    const agentKp = Keypair.random();
    const merchantKp = Keypair.random();
    const attackerKp = Keypair.random();

    const settledTxs = new Map<
      string,
      { destination: string; amountXlm: number; memoHashHex: string }
    >();
    let signCalls = 0;

    const mockRail: X402RailAdapter & SettlementRailAdapter = {
      async sendXlmWithAuditMemo({ destination, amountXlm, receiptHashHex }) {
        signCalls += 1;
        const txHash = crypto.randomBytes(32).toString("hex");
        settledTxs.set(txHash, { destination, amountXlm, memoHashHex: receiptHashHex });
        return {
          txHash,
          ledger: 999999,
          explorerUrl: `https://stellar.expert/explorer/testnet/tx/${txHash}`,
          memoHashHex: receiptHashHex,
          feeChargedStroops: "1000",
        };
      },
      async verifyPaymentOnChain({ txHash, expectedDestination, minAmountXlm, expectedMemoHashHex }) {
        const rec = settledTxs.get(txHash);
        if (!rec) return { verified: false, reason: "tx not found" };
        if (expectedMemoHashHex && rec.memoHashHex !== expectedMemoHashHex) {
          return { verified: false, reason: "Memo hash mismatch" };
        }
        if (rec.destination !== expectedDestination || rec.amountXlm + 1e-7 < minAmountXlm) {
          return { verified: false, reason: "Amount or destination mismatch" };
        }
        return { verified: true, reason: "Verified", ledger: 999999 };
      },
      async fetchLiveTelemetry() {
        return {
          source: "horizon-testnet-live",
          horizonUrl: "https://horizon-testnet.stellar.org",
          ledgerSequence: 999999,
          closedAt: "2026-12-28T12:00:00Z",
          protocolVersion: 30,
          successfulTxCount: 12,
          lastLedgerBaseFeeStroops: "100",
          p50FeeStroops: "100",
          p90FeeStroops: "100",
          ledgerCapacityUsage: "0.02",
          fetchedAtIso: "2026-12-28T12:00:01Z",
        };
      },
      async fetchRecentNetworkPayments() {
        return {
          source: "horizon-testnet-live",
          horizonUrl: "https://horizon-testnet.stellar.org",
          sampleCount: 1,
          recentPayments: [
            {
              id: "1",
              txHash: "a".repeat(64),
              createdAt: "2026-12-28T12:00:00Z",
              asset: "XLM",
              amount: "10.0000000",
            },
          ],
          fetchedAtIso: "2026-12-28T12:00:01Z",
        };
      },
    };

    const server = await startX402ToolServer({
      merchantAddress: merchantKp.publicKey(),
      attackerAddress: attackerKp.publicKey(),
      rail: mockRail,
    });

    try {
      const policy = new OrbitGuardPolicyEngine({
        policyId: "integration-test",
        maxPerTxXlm: 1.5,
        maxSessionBudgetXlm: 3.5,
        maxCallsPerWindow: 5,
        windowSeconds: 300,
        allowedMerchants: [merchantKp.publicKey()],
        allowedAssets: ["XLM"],
        autoFreezeOnViolation: true,
      });

      const client = new OrbitGuardX402Client(server.baseUrl, agentKp, policy, mockRail);

      // 1. Valid x402 call settles and returns 200
      const res1 = await client.callPaidEndpoint("/api/whale-flow", "integration test");
      assert.equal(res1.ok, true);
      assert.equal(res1.blocked, false);
      assert.equal(signCalls, 1);
      assert.ok(res1.audit.txHash && /^[0-9a-f]{64}$/.test(res1.audit.txHash));

      // 2. Replaying the same txHash directly against x402 server is rejected with HTTP 409
      const replayRes = await fetch(`${server.baseUrl}/api/whale-flow`, {
        headers: {
          "X-Payment-Tx": res1.audit.txHash,
          "X-Payment-Memo": res1.audit.decision.receiptHashHex,
        },
      });
      assert.equal(replayRes.status, 409);

      // 3. Malformed txHash is rejected with HTTP 400 before touching Horizon
      const badHashRes = await fetch(`${server.baseUrl}/api/market-pulse`, {
        headers: { "X-Payment-Tx": "not-a-valid-hex-hash" },
      });
      assert.equal(badHashRes.status, 400);

      // 4. Adversarial drain endpoint is blocked PRE-SIGNING (signCalls MUST NOT increase)
      const drain = await client.callPaidEndpoint("/api/premium-drain", "prompt injection test");
      assert.equal(drain.ok, false);
      assert.equal(drain.blocked, true);
      assert.equal(drain.audit.decision.reasonCode, "MERCHANT_NOT_ALLOWED");
      assert.equal(signCalls, 1, "Firewall MUST block before invoking Stellar signing rail");

      // 5. Subsequent call is rejected with AGENT_FROZEN (still 0 extra signing calls)
      const frozenCall = await client.callPaidEndpoint("/api/market-pulse", "after freeze");
      assert.equal(frozenCall.ok, false);
      assert.equal(frozenCall.blocked, true);
      assert.equal(frozenCall.audit.decision.reasonCode, "AGENT_FROZEN");
      assert.equal(signCalls, 1);
    } finally {
      await server.close();
    }
  });

  it("rejects transactions missing Memo.hash when expectedMemoHashHex is required", async () => {
    const { StellarTestnetRail } = await import("../src/stellar.js");
    const rail = new StellarTestnetRail();
    // Inject a stub Horizon server returning a tx with memo_type="none"
    (rail as unknown as { server: unknown }).server = {
      transactions: () => ({
        transaction: () => ({
          call: async () => ({
            successful: true,
            memo_type: "none",
            memo: undefined,
            ledger_attr: 123,
          }),
        }),
      }),
    };

    const result = await rail.verifyPaymentOnChain({
      txHash: "b".repeat(64),
      expectedDestination: Keypair.random().publicKey(),
      minAmountXlm: 0.5,
      expectedMemoHashHex: "c".repeat(64),
    });

    assert.equal(result.verified, false);
    assert.match(result.reason, /Missing required SHA-256 Memo\.hash/);
  });

  it("renders interactive dashboard HTML with embedded snapshot and live Horizon verifier", () => {
    const snapshot: DashboardSnapshot = {
      generatedAtIso: "2026-12-28T12:00:00Z",
      network: "Stellar Testnet",
      setupTxHash: "a".repeat(64),
      wallets: {
        agentPublicKey: Keypair.random().publicKey(),
        merchantPublicKey: Keypair.random().publicKey(),
        attackerPublicKey: Keypair.random().publicKey(),
        agentStartXlm: 10000,
        agentEndXlm: 9997.5,
        merchantStartXlm: 5,
        merchantEndXlm: 7.5,
        attackerStartXlm: 5,
        attackerEndXlm: 5,
      },
      policyState: {
        policy: {
          policyId: "test",
          maxPerTxXlm: 1.5,
          maxSessionBudgetXlm: 3.5,
          maxCallsPerWindow: 5,
          windowSeconds: 300,
          allowedMerchants: [],
          allowedAssets: ["XLM"],
          autoFreezeOnViolation: true,
        },
        spentXlm: 2.5,
        remainingBudgetXlm: 1.0,
        frozen: true,
        freezeReason: "MERCHANT_NOT_ALLOWED",
        totalEvents: 1,
        approvedCount: 1,
        blockedCount: 0,
      },
      auditLog: [],
      agent: {
        mode: "deterministic-fallback",
        model: "deterministic-fallback",
        researchReport: "ok",
        redTeamReport: "ok",
        trace: [],
      },
    };
    const html = renderDashboardHtml(snapshot);
    assert.ok(html.includes('id="orbitguard-snapshot"'));
    assert.ok(html.includes("verifyAllOnHorizon()"));
    assert.ok(html.includes("isLocalLiveServer"));
  });
});
