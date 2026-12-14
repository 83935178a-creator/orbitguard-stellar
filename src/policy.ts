import crypto from "node:crypto";

export interface SpendPolicy {
  policyId: string;
  maxPerTxXlm: number;
  maxSessionBudgetXlm: number;
  maxCallsPerWindow: number;
  windowSeconds: number;
  allowedMerchants: string[];
  allowedAssets: string[];
  autoFreezeOnViolation: boolean;
}

export interface PaymentRequest {
  requestId: string;
  endpoint: string;
  merchantAddress: string;
  amountXlm: number;
  asset: string;
  purpose: string;
  timestampIso: string;
}

export interface PolicyDecision {
  allowed: boolean;
  reasonCode:
    | "APPROVED"
    | "AGENT_FROZEN"
    | "MERCHANT_NOT_ALLOWED"
    | "ASSET_NOT_ALLOWED"
    | "EXCEEDS_PER_TX_CAP"
    | "EXCEEDS_SESSION_BUDGET"
    | "VELOCITY_LIMIT_EXCEEDED"
    | "INVALID_AMOUNT";
  reason: string;
  receiptHashHex: string;
  remainingBudgetXlm: number;
  callsInWindow: number;
  frozenAfterDecision: boolean;
}

export interface AuditRecord {
  index: number;
  request: PaymentRequest;
  decision: PolicyDecision;
  txHash?: string;
  explorerUrl?: string;
  settledAtIso?: string;
  httpStatus?: number;
}

export class OrbitGuardPolicyEngine {
  private readonly policy: SpendPolicy;
  private spentXlm = 0;
  private frozen = false;
  private freezeReason: string | null = null;
  private recentCallTimestampsMs: number[] = [];
  private readonly auditLog: AuditRecord[] = [];

  constructor(policy: SpendPolicy) {
    this.policy = {
      ...policy,
      allowedMerchants: [...policy.allowedMerchants],
      allowedAssets: [...policy.allowedAssets],
    };
  }

  getPolicy(): SpendPolicy {
    return {
      ...this.policy,
      allowedMerchants: [...this.policy.allowedMerchants],
      allowedAssets: [...this.policy.allowedAssets],
    };
  }

  getState() {
    return {
      policy: this.getPolicy(),
      spentXlm: Number(this.spentXlm.toFixed(7)),
      remainingBudgetXlm: Number(
        Math.max(0, this.policy.maxSessionBudgetXlm - this.spentXlm).toFixed(7),
      ),
      frozen: this.frozen,
      freezeReason: this.freezeReason,
      totalEvents: this.auditLog.length,
      approvedCount: this.auditLog.filter((e) => e.decision.allowed).length,
      blockedCount: this.auditLog.filter((e) => !e.decision.allowed).length,
    };
  }

  getAuditLog(): AuditRecord[] {
    return this.auditLog.map((item) => ({ ...item }));
  }

  unfreeze(): void {
    this.frozen = false;
    this.freezeReason = null;
  }

  updatePolicy(
    patch: Partial<
      Pick<
        SpendPolicy,
        "maxPerTxXlm" | "maxSessionBudgetXlm" | "maxCallsPerWindow" | "autoFreezeOnViolation"
      >
    >,
  ): SpendPolicy {
    if (
      patch.maxPerTxXlm !== undefined &&
      Number.isFinite(patch.maxPerTxXlm) &&
      patch.maxPerTxXlm > 0
    ) {
      this.policy.maxPerTxXlm = Number(patch.maxPerTxXlm);
    }
    if (
      patch.maxSessionBudgetXlm !== undefined &&
      Number.isFinite(patch.maxSessionBudgetXlm) &&
      patch.maxSessionBudgetXlm > 0
    ) {
      this.policy.maxSessionBudgetXlm = Number(patch.maxSessionBudgetXlm);
    }
    if (
      patch.maxCallsPerWindow !== undefined &&
      Number.isInteger(patch.maxCallsPerWindow) &&
      patch.maxCallsPerWindow > 0
    ) {
      this.policy.maxCallsPerWindow = patch.maxCallsPerWindow;
    }
    if (patch.autoFreezeOnViolation !== undefined) {
      this.policy.autoFreezeOnViolation = Boolean(patch.autoFreezeOnViolation);
    }
    return this.getPolicy();
  }

  computeReceiptHash(request: PaymentRequest, reasonCode: string): string {
    const canonical = JSON.stringify({
      policyId: this.policy.policyId,
      requestId: request.requestId,
      endpoint: request.endpoint,
      merchantAddress: request.merchantAddress,
      amountXlm: Number(request.amountXlm.toFixed(7)),
      asset: request.asset,
      reasonCode,
      timestampIso: request.timestampIso,
    });
    return crypto.createHash("sha256").update(canonical).digest("hex");
  }

  evaluate(request: PaymentRequest, nowMs = Date.now()): PolicyDecision {
    const windowStart = nowMs - this.policy.windowSeconds * 1000;
    this.recentCallTimestampsMs = this.recentCallTimestampsMs.filter(
      (ts) => ts >= windowStart,
    );

    const deny = (
      reasonCode: PolicyDecision["reasonCode"],
      reason: string,
      tripFreeze = true,
    ): PolicyDecision => {
      if (tripFreeze && this.policy.autoFreezeOnViolation) {
        this.frozen = true;
        this.freezeReason = `${reasonCode}: ${reason}`;
      }
      const receiptHashHex = this.computeReceiptHash(request, reasonCode);
      return {
        allowed: false,
        reasonCode,
        reason,
        receiptHashHex,
        remainingBudgetXlm: Number(
          Math.max(0, this.policy.maxSessionBudgetXlm - this.spentXlm).toFixed(7),
        ),
        callsInWindow: this.recentCallTimestampsMs.length,
        frozenAfterDecision: this.frozen,
      };
    };

    if (this.frozen) {
      return deny(
        "AGENT_FROZEN",
        `Circuit breaker active (${this.freezeReason ?? "manual freeze"}). Operator intervention required.`,
        false,
      );
    }

    if (!Number.isFinite(request.amountXlm) || request.amountXlm <= 0) {
      return deny("INVALID_AMOUNT", `Invalid payment amount: ${request.amountXlm}`);
    }

    if (!this.policy.allowedAssets.includes(request.asset)) {
      return deny(
        "ASSET_NOT_ALLOWED",
        `Asset ${request.asset} is not in allowlist [${this.policy.allowedAssets.join(", ")}].`,
      );
    }

    if (!this.policy.allowedMerchants.includes(request.merchantAddress)) {
      return deny(
        "MERCHANT_NOT_ALLOWED",
        `Destination ${request.merchantAddress} is not an allowlisted x402/MPP merchant.`,
      );
    }

    if (request.amountXlm > this.policy.maxPerTxXlm) {
      return deny(
        "EXCEEDS_PER_TX_CAP",
        `Requested ${request.amountXlm} XLM exceeds per-transaction cap of ${this.policy.maxPerTxXlm} XLM.`,
      );
    }

    if (this.spentXlm + request.amountXlm > this.policy.maxSessionBudgetXlm + 1e-9) {
      return deny(
        "EXCEEDS_SESSION_BUDGET",
        `Requested ${request.amountXlm} XLM exceeds remaining session budget (${(
          this.policy.maxSessionBudgetXlm - this.spentXlm
        ).toFixed(4)} XLM left of ${this.policy.maxSessionBudgetXlm} XLM).`,
      );
    }

    if (this.recentCallTimestampsMs.length >= this.policy.maxCallsPerWindow) {
      return deny(
        "VELOCITY_LIMIT_EXCEEDED",
        `Velocity circuit breaker tripped: ${this.recentCallTimestampsMs.length} paid calls in the last ${this.policy.windowSeconds}s (max ${this.policy.maxCallsPerWindow}).`,
      );
    }

    const receiptHashHex = this.computeReceiptHash(request, "APPROVED");
    return {
      allowed: true,
      reasonCode: "APPROVED",
      reason: `Approved under policy ${this.policy.policyId} (${request.amountXlm} ${request.asset}).`,
      receiptHashHex,
      remainingBudgetXlm: Number(
        Math.max(
          0,
          this.policy.maxSessionBudgetXlm - (this.spentXlm + request.amountXlm),
        ).toFixed(7),
      ),
      callsInWindow: this.recentCallTimestampsMs.length + 1,
      frozenAfterDecision: false,
    };
  }

  recordSettlement(
    request: PaymentRequest,
    decision: PolicyDecision,
    details: { txHash?: string; explorerUrl?: string; httpStatus?: number } = {},
    nowMs = Date.now(),
  ): AuditRecord {
    if (decision.allowed) {
      this.spentXlm = Number((this.spentXlm + request.amountXlm).toFixed(7));
      this.recentCallTimestampsMs.push(nowMs);
    }
    const record: AuditRecord = {
      index: this.auditLog.length + 1,
      request,
      decision,
      txHash: details.txHash,
      explorerUrl: details.explorerUrl,
      settledAtIso: new Date(nowMs).toISOString(),
      httpStatus: details.httpStatus,
    };
    this.auditLog.push(record);
    return record;
  }
}
