import dns from "node:dns";
import {
  Asset,
  BASE_FEE,
  Horizon,
  Keypair,
  Memo,
  Networks,
  Operation,
  TransactionBuilder,
} from "@stellar/stellar-sdk";

dns.setDefaultResultOrder("ipv4first");

export const TESTNET_HORIZON_URL =
  process.env.STELLAR_HORIZON_URL || "https://horizon-testnet.stellar.org";
export const FRIENDBOT_URL =
  process.env.STELLAR_FRIENDBOT_URL || "https://friendbot.stellar.org";

export interface SettlementResult {
  txHash: string;
  ledger: number;
  explorerUrl: string;
  memoHashHex: string;
  feeChargedStroops: string;
}

export interface LiveHorizonTelemetry {
  source: "horizon-testnet-live" | "fallback";
  horizonUrl: string;
  ledgerSequence: number | null;
  closedAt: string | null;
  protocolVersion: number | null;
  successfulTxCount: number | null;
  lastLedgerBaseFeeStroops: string | null;
  p50FeeStroops: string | null;
  p90FeeStroops: string | null;
  ledgerCapacityUsage: string | null;
  fetchedAtIso: string;
}

export interface RecentPaymentSummary {
  id: string;
  txHash: string;
  createdAt: string;
  asset: string;
  amount: string;
}

export interface LivePaymentStreamTelemetry {
  source: "horizon-testnet-live" | "fallback";
  horizonUrl: string;
  sampleCount: number;
  recentPayments: RecentPaymentSummary[];
  fetchedAtIso: string;
}

export interface InspectedTransaction {
  hash: string;
  ledger: number;
  createdAt: string;
  successful: boolean;
  sourceAccount: string;
  memoType: string;
  memoHashHex: string | null;
  feeChargedStroops: string;
  explorerUrl: string;
  payments: Array<{
    from: string;
    to: string;
    asset: string;
    amount: string;
  }>;
}

async function withRetry<T>(fn: () => Promise<T>, maxRetries = 4): Promise<T> {
  let lastErr: unknown;
  for (let attempt = 1; attempt <= maxRetries; attempt += 1) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      if (attempt < maxRetries) {
        await new Promise((r) => setTimeout(r, 1500 * attempt));
      }
    }
  }
  throw lastErr;
}

export class StellarTestnetRail {
  private readonly server: Horizon.Server;
  private readonly horizonUrl: string;
  private readonly networkPassphrase: string;

  constructor(
    horizonUrl = TESTNET_HORIZON_URL,
    networkPassphrase = Networks.TESTNET,
  ) {
    this.horizonUrl = horizonUrl.replace(/\/+$/, "");
    this.server = new Horizon.Server(this.horizonUrl);
    this.networkPassphrase = networkPassphrase;
  }

  createEphemeralKeypair(): Keypair {
    return Keypair.random();
  }

  async fundWithFriendbot(publicKey: string, maxRetries = 3): Promise<void> {
    const url = `${FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`;
    let lastErr: unknown;
    for (let attempt = 1; attempt <= maxRetries; attempt += 1) {
      try {
        const res = await fetch(url, {
          method: "GET",
          signal: AbortSignal.timeout(25_000),
        });
        if (res.ok) return;
        const text = await res.text();
        if (text.includes("createAccountAlreadyExist")) return;
        lastErr = new Error(
          `Friendbot funding failed for ${publicKey} (${res.status}): ${text.slice(0, 200)}`,
        );
      } catch (err) {
        lastErr = err;
      }
      if (attempt < maxRetries) {
        await new Promise((r) => setTimeout(r, 1500 * attempt));
      }
    }
    throw lastErr;
  }

  async createAccountsFromFunder(
    funder: Keypair,
    destinations: Array<{ publicKey: string; startingBalanceXlm: number }>,
  ): Promise<string> {
    return withRetry(async () => {
      const sourceAccount = await this.server.loadAccount(funder.publicKey());
      const builder = new TransactionBuilder(sourceAccount, {
        fee: String(Number(BASE_FEE) * 10),
        networkPassphrase: this.networkPassphrase,
      });
      for (const d of destinations) {
        builder.addOperation(
          Operation.createAccount({
            destination: d.publicKey,
            startingBalance: d.startingBalanceXlm.toFixed(7),
          }),
        );
      }
      const tx = builder.addMemo(Memo.text("OrbitGuard setup")).setTimeout(60).build();
      tx.sign(funder);
      const submitted = await this.server.submitTransaction(tx);
      return submitted.hash;
    });
  }

  async getXlmBalance(publicKey: string, maxRetries = 3): Promise<number> {
    let lastErr: unknown;
    for (let attempt = 1; attempt <= maxRetries; attempt += 1) {
      try {
        const res = await fetch(
          `${this.horizonUrl}/accounts/${encodeURIComponent(publicKey)}`,
          { signal: AbortSignal.timeout(15_000) },
        );
        if (!res.ok) {
          throw new Error(`Horizon account fetch failed (${res.status})`);
        }
        const account = (await res.json()) as {
          balances?: Array<{ asset_type: string; balance: string }>;
        };
        const native = account.balances?.find((b) => b.asset_type === "native");
        return native ? Number(native.balance) : 0;
      } catch (err) {
        lastErr = err;
        if (attempt < maxRetries) {
          await new Promise((r) => setTimeout(r, 1000 * attempt));
        }
      }
    }
    throw lastErr;
  }

  async sendXlmWithAuditMemo(params: {
    sender: Keypair;
    destination: string;
    amountXlm: number;
    receiptHashHex: string;
  }): Promise<SettlementResult> {
    const { sender, destination, amountXlm, receiptHashHex } = params;
    return withRetry(async () => {
      const sourceAccount = await this.server.loadAccount(sender.publicKey());
      const amountStr = amountXlm.toFixed(7);

      const tx = new TransactionBuilder(sourceAccount, {
        fee: String(Number(BASE_FEE) * 10),
        networkPassphrase: this.networkPassphrase,
      })
        .addOperation(
          Operation.payment({
            destination,
            asset: Asset.native(),
            amount: amountStr,
          }),
        )
        .addMemo(Memo.hash(receiptHashHex))
        .setTimeout(60)
        .build();

      tx.sign(sender);
      const submitted = await this.server.submitTransaction(tx);

      return {
        txHash: submitted.hash,
        ledger: submitted.ledger,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${submitted.hash}`,
        memoHashHex: receiptHashHex,
        feeChargedStroops: String(Number(BASE_FEE) * 10),
      };
    });
  }

  async verifyPaymentOnChain(params: {
    txHash: string;
    expectedDestination: string;
    minAmountXlm: number;
    expectedMemoHashHex?: string;
  }): Promise<{ verified: boolean; reason: string; ledger?: number }> {
    const { txHash, expectedDestination, minAmountXlm, expectedMemoHashHex } =
      params;

    try {
      const tx = await this.server.transactions().transaction(txHash).call();
      if (!tx.successful) {
        return { verified: false, reason: "Transaction did not succeed on ledger." };
      }

      if (expectedMemoHashHex) {
        if (tx.memo_type !== "hash" || !tx.memo) {
          return {
            verified: false,
            reason: `Missing required SHA-256 Memo.hash on transaction (memo_type=${tx.memo_type}).`,
          };
        }
        const memoHex = Buffer.from(tx.memo, "base64").toString("hex");
        if (memoHex.toLowerCase() !== expectedMemoHashHex.toLowerCase()) {
          return {
            verified: false,
            reason: `Memo hash mismatch (got ${memoHex}, expected ${expectedMemoHashHex}).`,
          };
        }
      }

      const ops = await this.server.operations().forTransaction(txHash).call();
      const match = ops.records.find((op) => {
        if (op.type !== "payment") return false;
        const p = op as Horizon.ServerApi.PaymentOperationRecord;
        return (
          p.asset_type === "native" &&
          p.to === expectedDestination &&
          Number(p.amount) + 1e-7 >= minAmountXlm
        );
      });

      if (!match) {
        return {
          verified: false,
          reason: `No native XLM payment >= ${minAmountXlm} to ${expectedDestination} found in tx ${txHash}.`,
        };
      }

      return {
        verified: true,
        reason: `Verified on Stellar Testnet ledger #${tx.ledger_attr}.`,
        ledger: tx.ledger_attr,
      };
    } catch (err) {
      return {
        verified: false,
        reason: `Horizon verification error: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  async fetchLiveTelemetry(): Promise<LiveHorizonTelemetry> {
    const fetchedAtIso = new Date().toISOString();
    try {
      const [feeRes, ledgerRes] = await Promise.all([
        fetch(`${this.horizonUrl}/fee_stats`, {
          signal: AbortSignal.timeout(8_000),
        }),
        fetch(`${this.horizonUrl}/ledgers?order=desc&limit=1`, {
          signal: AbortSignal.timeout(8_000),
        }),
      ]);

      if (!feeRes.ok || !ledgerRes.ok) {
        throw new Error(`Horizon status fee=${feeRes.status} ledger=${ledgerRes.status}`);
      }

      const feeStats = (await feeRes.json()) as {
        last_ledger_base_fee?: string;
        ledger_capacity_usage?: string;
        fee_charged?: { p50?: string; p90?: string };
      };
      const ledgerPayload = (await ledgerRes.json()) as {
        _embedded?: {
          records?: Array<{
            sequence?: number;
            closed_at?: string;
            protocol_version?: number;
            successful_transaction_count?: number;
          }>;
        };
      };
      const latest = ledgerPayload._embedded?.records?.[0];

      return {
        source: "horizon-testnet-live",
        horizonUrl: this.horizonUrl,
        ledgerSequence: latest?.sequence ?? null,
        closedAt: latest?.closed_at ?? null,
        protocolVersion: latest?.protocol_version ?? null,
        successfulTxCount: latest?.successful_transaction_count ?? null,
        lastLedgerBaseFeeStroops: feeStats.last_ledger_base_fee ?? null,
        p50FeeStroops: feeStats.fee_charged?.p50 ?? null,
        p90FeeStroops: feeStats.fee_charged?.p90 ?? null,
        ledgerCapacityUsage: feeStats.ledger_capacity_usage ?? null,
        fetchedAtIso,
      };
    } catch {
      return {
        source: "fallback",
        horizonUrl: this.horizonUrl,
        ledgerSequence: null,
        closedAt: null,
        protocolVersion: null,
        successfulTxCount: null,
        lastLedgerBaseFeeStroops: String(BASE_FEE),
        p50FeeStroops: String(BASE_FEE),
        p90FeeStroops: String(Number(BASE_FEE) * 2),
        ledgerCapacityUsage: "0.00",
        fetchedAtIso,
      };
    }
  }

  async fetchRecentNetworkPayments(limit = 5): Promise<LivePaymentStreamTelemetry> {
    const fetchedAtIso = new Date().toISOString();
    try {
      const res = await fetch(
        `${this.horizonUrl}/payments?order=desc&limit=${Math.max(1, Math.min(20, limit))}`,
        { signal: AbortSignal.timeout(8_000) },
      );
      if (!res.ok) {
        throw new Error(`Horizon payments status=${res.status}`);
      }
      const payload = (await res.json()) as {
        _embedded?: {
          records?: Array<{
            id?: string;
            transaction_hash?: string;
            created_at?: string;
            type?: string;
            asset_type?: string;
            asset_code?: string;
            amount?: string;
            starting_balance?: string;
          }>;
        };
      };
      const records = payload._embedded?.records ?? [];
      const recentPayments: RecentPaymentSummary[] = records.map((r) => ({
        id: r.id ?? "",
        txHash: r.transaction_hash ?? "",
        createdAt: r.created_at ?? "",
        asset:
          r.asset_type === "native" || r.type === "create_account"
            ? "XLM"
            : r.asset_code || "ISSUED",
        amount: r.amount ?? r.starting_balance ?? "0",
      }));
      return {
        source: "horizon-testnet-live",
        horizonUrl: this.horizonUrl,
        sampleCount: recentPayments.length,
        recentPayments,
        fetchedAtIso,
      };
    } catch {
      return {
        source: "fallback",
        horizonUrl: this.horizonUrl,
        sampleCount: 0,
        recentPayments: [],
        fetchedAtIso,
      };
    }
  }

  async inspectTransaction(txHash: string): Promise<InspectedTransaction> {
    const tx = await this.server.transactions().transaction(txHash).call();
    const ops = await this.server.operations().forTransaction(txHash).call();

    const payments = ops.records
      .filter((op) => op.type === "payment")
      .map((op) => {
        const p = op as Horizon.ServerApi.PaymentOperationRecord;
        return {
          from: p.from,
          to: p.to,
          asset: p.asset_type === "native" ? "XLM" : `${p.asset_code}:${p.asset_issuer}`,
          amount: p.amount,
        };
      });

    const memoHashHex =
      tx.memo_type === "hash" && tx.memo
        ? Buffer.from(tx.memo, "base64").toString("hex")
        : null;

    return {
      hash: tx.hash,
      ledger: tx.ledger_attr,
      createdAt: tx.created_at,
      successful: tx.successful,
      sourceAccount: tx.source_account,
      memoType: tx.memo_type,
      memoHashHex,
      feeChargedStroops: String(tx.fee_charged),
      explorerUrl: `https://stellar.expert/explorer/testnet/tx/${tx.hash}`,
      payments,
    };
  }
}
