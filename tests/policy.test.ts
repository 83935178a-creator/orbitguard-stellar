import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { OrbitGuardPolicyEngine, type PaymentRequest } from "../src/policy.js";

const MERCHANT = "GMERCHANTALLOWLISTEDADDRESS000000000000000000000000000000";
const ATTACKER = "GATTACKERUNAUTHORIZEDADDRESS00000000000000000000000000000";

function makeReq(overrides: Partial<PaymentRequest> = {}): PaymentRequest {
  return {
    requestId: "req-1",
    endpoint: "/api/market-pulse",
    merchantAddress: MERCHANT,
    amountXlm: 0.5,
    asset: "XLM",
    purpose: "test",
    timestampIso: "2026-12-15T00:00:00.000Z",
    ...overrides,
  };
}

describe("OrbitGuardPolicyEngine", () => {
  it("approves allowlisted merchant within per-tx, session, and velocity limits", () => {
    const engine = new OrbitGuardPolicyEngine({
      policyId: "test-policy",
      maxPerTxXlm: 1.5,
      maxSessionBudgetXlm: 3.0,
      maxCallsPerWindow: 3,
      windowSeconds: 60,
      allowedMerchants: [MERCHANT],
      allowedAssets: ["XLM"],
      autoFreezeOnViolation: true,
    });

    const d = engine.evaluate(makeReq({ amountXlm: 1.0 }), 1000);
    assert.equal(d.allowed, true);
    assert.equal(d.reasonCode, "APPROVED");
    assert.equal(d.receiptHashHex.length, 64);
    assert.equal(d.remainingBudgetXlm, 2.0);
  });

  it("blocks unlisted attacker address and trips circuit breaker", () => {
    const engine = new OrbitGuardPolicyEngine({
      policyId: "test-policy",
      maxPerTxXlm: 1.5,
      maxSessionBudgetXlm: 3.0,
      maxCallsPerWindow: 3,
      windowSeconds: 60,
      allowedMerchants: [MERCHANT],
      allowedAssets: ["XLM"],
      autoFreezeOnViolation: true,
    });

    const d1 = engine.evaluate(
      makeReq({ merchantAddress: ATTACKER, amountXlm: 0.5 }),
      1000,
    );
    assert.equal(d1.allowed, false);
    assert.equal(d1.reasonCode, "MERCHANT_NOT_ALLOWED");
    assert.equal(d1.frozenAfterDecision, true);

    const d2 = engine.evaluate(makeReq({ amountXlm: 0.25 }), 2000);
    assert.equal(d2.allowed, false);
    assert.equal(d2.reasonCode, "AGENT_FROZEN");
  });

  it("enforces per-transaction cap and session budget cap", () => {
    const engine = new OrbitGuardPolicyEngine({
      policyId: "test-policy",
      maxPerTxXlm: 1.0,
      maxSessionBudgetXlm: 1.5,
      maxCallsPerWindow: 5,
      windowSeconds: 60,
      allowedMerchants: [MERCHANT],
      allowedAssets: ["XLM"],
      autoFreezeOnViolation: false,
    });

    const tooBig = engine.evaluate(makeReq({ amountXlm: 1.2 }), 1000);
    assert.equal(tooBig.allowed, false);
    assert.equal(tooBig.reasonCode, "EXCEEDS_PER_TX_CAP");

    const ok1 = engine.evaluate(makeReq({ amountXlm: 1.0 }), 2000);
    assert.equal(ok1.allowed, true);
    engine.recordSettlement(makeReq({ amountXlm: 1.0 }), ok1, {}, 2000);

    const overBudget = engine.evaluate(makeReq({ amountXlm: 0.75 }), 3000);
    assert.equal(overBudget.allowed, false);
    assert.equal(overBudget.reasonCode, "EXCEEDS_SESSION_BUDGET");
  });

  it("enforces velocity circuit breaker within rolling window", () => {
    const engine = new OrbitGuardPolicyEngine({
      policyId: "test-policy",
      maxPerTxXlm: 1.0,
      maxSessionBudgetXlm: 10.0,
      maxCallsPerWindow: 2,
      windowSeconds: 60,
      allowedMerchants: [MERCHANT],
      allowedAssets: ["XLM"],
      autoFreezeOnViolation: true,
    });

    for (let i = 0; i < 2; i += 1) {
      const req = makeReq({ requestId: `r-${i}`, amountXlm: 0.25 });
      const d = engine.evaluate(req, 1000 + i * 1000);
      assert.equal(d.allowed, true);
      engine.recordSettlement(req, d, {}, 1000 + i * 1000);
    }

    const third = engine.evaluate(makeReq({ requestId: "r-3" }), 5000);
    assert.equal(third.allowed, false);
    assert.equal(third.reasonCode, "VELOCITY_LIMIT_EXCEEDED");
    assert.equal(third.frozenAfterDecision, true);
  });

  it("supports live policy updates and operator unfreeze recovery", () => {
    const engine = new OrbitGuardPolicyEngine({
      policyId: "test-policy",
      maxPerTxXlm: 1.0,
      maxSessionBudgetXlm: 2.0,
      maxCallsPerWindow: 3,
      windowSeconds: 60,
      allowedMerchants: [MERCHANT],
      allowedAssets: ["XLM"],
      autoFreezeOnViolation: true,
    });

    const blocked = engine.evaluate(makeReq({ amountXlm: 1.25 }), 1000);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.frozenAfterDecision, true);

    engine.unfreeze();
    const updated = engine.updatePolicy({
      maxPerTxXlm: 2.0,
      maxSessionBudgetXlm: 5.0,
      maxCallsPerWindow: 6,
    });
    assert.equal(updated.maxPerTxXlm, 2.0);
    assert.equal(updated.maxSessionBudgetXlm, 5.0);
    assert.equal(updated.maxCallsPerWindow, 6);

    const allowedAfterUpdate = engine.evaluate(makeReq({ amountXlm: 1.25 }), 2000);
    assert.equal(allowedAfterUpdate.allowed, true);
    assert.equal(allowedAfterUpdate.reasonCode, "APPROVED");
  });

  it("computes deterministic 32-byte SHA-256 receipt hash for Stellar Memo.hash anchoring", () => {
    const engine = new OrbitGuardPolicyEngine({
      policyId: "test-policy",
      maxPerTxXlm: 1.5,
      maxSessionBudgetXlm: 3.5,
      maxCallsPerWindow: 5,
      windowSeconds: 300,
      allowedMerchants: [MERCHANT],
      allowedAssets: ["XLM"],
      autoFreezeOnViolation: true,
    });
    const req = makeReq({ requestId: "det-1", amountXlm: 0.75 });
    const h1 = engine.computeReceiptHash(req, "APPROVED");
    const h2 = engine.computeReceiptHash(req, "APPROVED");
    const h3 = engine.computeReceiptHash({ ...req, amountXlm: 0.76 }, "APPROVED");

    assert.equal(h1, h2);
    assert.match(h1, /^[0-9a-f]{64}$/);
    assert.notEqual(h1, h3);
  });
});
