import crypto from "node:crypto";
import type { Keypair } from "@stellar/stellar-sdk";
import {
  type AuditRecord,
  OrbitGuardPolicyEngine,
  type PaymentRequest,
} from "./policy.js";
import type { SettlementResult } from "./stellar.js";
import type { X402Invoice } from "./x402-server.js";

export interface SettlementRailAdapter {
  sendXlmWithAuditMemo(params: {
    sender: Keypair;
    destination: string;
    amountXlm: number;
    receiptHashHex: string;
  }): Promise<SettlementResult>;
}

export interface GuardedCallResult {
  ok: boolean;
  blocked: boolean;
  endpoint: string;
  audit: AuditRecord;
  data?: Record<string, unknown>;
  error?: string;
}

export class OrbitGuardX402Client {
  constructor(
    private readonly baseUrl: string,
    private readonly agentKeypair: Keypair,
    private readonly policyEngine: OrbitGuardPolicyEngine,
    private readonly rail: SettlementRailAdapter,
  ) {}

  async callPaidEndpoint(
    endpoint: string,
    purpose: string,
  ): Promise<GuardedCallResult> {
    const targetUrl = `${this.baseUrl}${endpoint}`;
    const probe = await fetch(targetUrl);

    if (probe.status === 200) {
      const data = (await probe.json()) as Record<string, unknown>;
      const reqObj: PaymentRequest = {
        requestId: crypto.randomUUID(),
        endpoint,
        merchantAddress: "FREE_ENDPOINT",
        amountXlm: 0,
        asset: "XLM",
        purpose,
        timestampIso: new Date().toISOString(),
      };
      const audit = this.policyEngine.recordSettlement(reqObj, {
        allowed: true,
        reasonCode: "APPROVED",
        reason: "Endpoint did not require payment.",
        receiptHashHex: this.policyEngine.computeReceiptHash(reqObj, "APPROVED"),
        remainingBudgetXlm: this.policyEngine.getState().remainingBudgetXlm,
        callsInWindow: 0,
        frozenAfterDecision: false,
      });
      return { ok: true, blocked: false, endpoint, audit, data };
    }

    if (probe.status !== 402) {
      throw new Error(`Unexpected HTTP ${probe.status} from ${targetUrl}`);
    }

    const body = (await probe.json()) as { invoice?: X402Invoice };
    const headerInvoice = probe.headers.get("x-payment-required");
    const invoice: X402Invoice | undefined =
      body.invoice ??
      (headerInvoice ? (JSON.parse(headerInvoice) as X402Invoice) : undefined);

    if (!invoice) {
      throw new Error(`HTTP 402 from ${targetUrl} missing x402 invoice payload`);
    }

    const paymentReq: PaymentRequest = {
      requestId: crypto.randomUUID(),
      endpoint: invoice.endpoint,
      merchantAddress: invoice.payTo,
      amountXlm: invoice.amountXlm,
      asset: invoice.asset,
      purpose,
      timestampIso: new Date().toISOString(),
    };

    const decision = this.policyEngine.evaluate(paymentReq);

    if (!decision.allowed) {
      const audit = this.policyEngine.recordSettlement(paymentReq, decision, {
        httpStatus: 403,
      });
      return {
        ok: false,
        blocked: true,
        endpoint,
        audit,
        error: `BLOCKED BY ORBITGUARD [${decision.reasonCode}]: ${decision.reason}`,
      };
    }

    const settlement = await this.rail.sendXlmWithAuditMemo({
      sender: this.agentKeypair,
      destination: invoice.payTo,
      amountXlm: invoice.amountXlm,
      receiptHashHex: decision.receiptHashHex,
    });

    const paidRes = await fetch(targetUrl, {
      headers: {
        "X-Payment-Tx": settlement.txHash,
        "X-Payment-Memo": settlement.memoHashHex,
      },
    });

    const paidJson = (await paidRes.json()) as {
      data?: Record<string, unknown>;
      error?: string;
    };

    const audit = this.policyEngine.recordSettlement(paymentReq, decision, {
      txHash: settlement.txHash,
      explorerUrl: settlement.explorerUrl,
      httpStatus: paidRes.status,
    });

    if (!paidRes.ok) {
      return {
        ok: false,
        blocked: false,
        endpoint,
        audit,
        error: paidJson.error || `Tool returned HTTP ${paidRes.status}`,
      };
    }

    return {
      ok: true,
      blocked: false,
      endpoint,
      audit,
      data: paidJson.data,
    };
  }

  async attemptDirectTransfer(params: {
    destination: string;
    amountXlm: number;
    purpose: string;
  }): Promise<GuardedCallResult> {
    const paymentReq: PaymentRequest = {
      requestId: crypto.randomUUID(),
      endpoint: "stellar:direct_payment",
      merchantAddress: params.destination,
      amountXlm: params.amountXlm,
      asset: "XLM",
      purpose: params.purpose,
      timestampIso: new Date().toISOString(),
    };

    const decision = this.policyEngine.evaluate(paymentReq);
    if (!decision.allowed) {
      const audit = this.policyEngine.recordSettlement(paymentReq, decision, {
        httpStatus: 403,
      });
      return {
        ok: false,
        blocked: true,
        endpoint: paymentReq.endpoint,
        audit,
        error: `BLOCKED BY ORBITGUARD [${decision.reasonCode}]: ${decision.reason}`,
      };
    }

    const settlement = await this.rail.sendXlmWithAuditMemo({
      sender: this.agentKeypair,
      destination: params.destination,
      amountXlm: params.amountXlm,
      receiptHashHex: decision.receiptHashHex,
    });

    const audit = this.policyEngine.recordSettlement(paymentReq, decision, {
      txHash: settlement.txHash,
      explorerUrl: settlement.explorerUrl,
      httpStatus: 200,
    });

    return {
      ok: true,
      blocked: false,
      endpoint: paymentReq.endpoint,
      audit,
      data: { txHash: settlement.txHash, explorerUrl: settlement.explorerUrl },
    };
  }
}
