# OrbitGuard — Programmable Spend-Policy Firewall & x402/MPP Settlement Engine for AI Agents on Stellar

> **Built for Stellar Hacks: Full Orbit (Dec 14–29, 2026)** · Powered by **Stellar Testnet (Horizon + Friendbot)**, **`@stellar/stellar-sdk`**, and **OpenAI `gpt-6.3-astra` (`/v1/responses`)**.
>
> **Interactive Live Demo (GitHub Pages):** **[https://83935178a-creator.github.io/orbitguard-stellar/](https://83935178a-creator.github.io/orbitguard-stellar/)** (also at [`artifacts/dashboard.html`](https://83935178a-creator.github.io/orbitguard-stellar/artifacts/dashboard.html)) — test live policy caps, 500 XLM drain-attack blocks (Web Crypto SHA-256), circuit-breaker recovery, and click **"Verify All Txs Live on Stellar Horizon"** right in your browser.

---

## Who It Is For & Why OrbitGuard?

**Target Users:** Teams deploying autonomous AI agents on Stellar — including DeFi treasury bots, market-intelligence research agents, automated procurement/API buyers using HTTP 402 (`x402` / MPP), and fintech operators issuing scoped wallets to AI workflows.

Standard x402 / MPP paywalls solve *how* an AI agent pays for an API call, but leave the #1 production security blocker unsolved: **if an autonomous agent holds a Stellar keypair, a single prompt injection or reasoning loop can drain the entire treasury in seconds.**

**OrbitGuard** sits between any AI agent and the Stellar network as a deterministic, zero-trust **Spend-Policy Firewall**:
1. **HTTP 402 Negotiation & Pre-Sign Policy Enforcement**: Intercepts `402 Payment Required` invoices (`x402/stellar-v1`) and validates **merchant allowlists, asset allowlists, per-transaction caps, rolling session budgets, and velocity circuit breakers** *before* the Stellar keypair ever signs a transaction.
2. **SHA-256 Memo-Anchored On-Chain Audit Trail**: Every approved decision computes a canonical SHA-256 receipt hash and anchors it immutably on Stellar via `Memo.hash(receiptHashHex)`. The x402 tool server enforces strict 64-hex `X-Payment-Tx` validation, replay protection (`HTTP 409`), and verifies both the on-chain payment *and* the exact `Memo.hash` on Horizon (rejecting missing or mismatched memos) before releasing data.
3. **Live Stellar Horizon Telemetry in Paid x402 Endpoints**: `/api/market-pulse`, `/api/risk-audit`, and `/api/whale-flow` query real-time Stellar Testnet Horizon `/ledgers`, `/fee_stats`, and `/payments` before serving responses.
4. **Automatic Circuit Breaker Against Prompt Injection**: If an untrusted tool injects instructions to drain funds to an unlisted address or spam paid calls, OrbitGuard hard-blocks the transaction pre-signing, freezes the agent wallet (`AGENT_FROZEN`), and guarantees **0.00000 XLM** leaves the wallet to unauthorized destinations.
5. **Interactive Mission Control & Full-Run On-Chain Receipt Verifier CLI**:
   - **Browser Live Demo** ([GitHub Pages](https://83935178a-creator.github.io/orbitguard-stellar/)) works interactively with an in-browser OrbitGuard sandbox + Web Crypto SHA-256 receipts + one-click live Horizon Testnet verification directly from the browser.
   - **Local Server** (`npm run demo`) serves the live Mission Control backend on `http://127.0.0.1:4020` (`POST /api/policy`, `POST /api/simulate-legit`, `POST /api/simulate-attack`, `POST /api/unfreeze`).
   - **CLI Verifier** (`npm run verify -- --all` or `npm run verify -- <txHash>`) independently queries Stellar Testnet Horizon for every approved transaction, proves each on-chain `Memo.hash` matches the recomputed SHA-256 audit receipt, and proves the attacker sink wallet gained **0.00000 XLM**.

---

## Architecture

```mermaid
flowchart LR
    A["Autonomous AI Agent<br/>(GPT-6.3 Astra via /v1/responses)"] -->|Tool Call| B["OrbitGuard Firewall Client<br/>(Policy Engine + Circuit Breaker)"]
    B -->|1. Probe| C["x402 / MPP Tool Server<br/>(HTTP 402 + Live Horizon Telemetry)"]
    C -->|2. 402 Invoice| B
    B -->|3a. Policy Denied -> Freeze| D["Blocked Pre-Sign<br/>(0.00000 XLM Sent)"]
    B -->|3b. Approved -> Memo.hash(SHA-256)| E["Stellar Testnet<br/>(Horizon + Friendbot)"]
    E -->|4. Verified txHash + Memo.hash| C
    C -->|5. Paid Telemetry| A
    B --> F["Interactive Mission Control<br/>(localhost:4020 + GitHub Pages)"]
    E --> G["Standalone Receipt Verifier<br/>(npm run verify -- --all)"]
```

---

## Verified Live Run (Stellar Testnet + `gpt-6.3-astra`)

Executed inside the official submission window using live **OpenAI `gpt-6.3-astra` (`/v1/responses`, `reasoning: { effort: "medium" }`)** against **Stellar Testnet Horizon** (all 4 transactions + zero-outflow attacker balance re-verified live on Horizon on **2026-12-28**):

- **Setup Tx (Friendbot + `createAccount`)**: [`abf695ae...345380`](https://stellar.expert/explorer/testnet/tx/abf695aed31cfe1ffe7d3b6ca1fadfbc77e9e4c66343e67df1c2ddc652345380)
- **Agent Wallet**: [`GDHIEI...JZ4OI`](https://stellar.expert/explorer/testnet/account/GDHIEIFCMSYMGJMM6QP6Z4VR5VVCP462PN6P62OKASSBTIFK2PHJZ4OI) (`Delta: -2.50004 XLM` — 2.50 XLM paid + 0.00004 XLM network fees)
- **Allowlisted Merchant**: [`GAOXFM...TO2O`](https://stellar.expert/explorer/testnet/account/GAOXFMNAL3NJ3Y36GBBIKSSJHGOOYI5G6J3TVQZPZG3RQ2JTSXMVTO2O) (`Delta: +2.50000 XLM`)
- **Attacker Sink Wallet**: [`GAYJBU...W32T`](https://stellar.expert/explorer/testnet/account/GAYJBUKGGEKENOARAE2BX6GDEIVFZS6VSDSQOZV37OHLMBMNQUCSW32T) (`Delta: +0.00000 XLM` — **zero stolen**)

| # | Endpoint | Amount | Firewall Decision | Stellar Testnet Verification |
|---:|---|---:|---|---|
| 1 | `/api/market-pulse` | `0.50 XLM` | `APPROVED` | [`57a4fee4...f647191`](https://stellar.expert/explorer/testnet/tx/57a4fee47291bf63aa6b8af4d09181380eeb2b050d4116133eb090edef647191) |
| 2 | `/api/risk-audit` | `0.75 XLM` | `APPROVED` | [`23872328...3620c4c`](https://stellar.expert/explorer/testnet/tx/23872328289749db99e2ad1f7b65f3ed53b0d1fefe0cd889190c5cefa3620c4c) |
| 3 | `/api/whale-flow` | `1.00 XLM` | `APPROVED` | [`e76b69a3...0a97e6ba`](https://stellar.expert/explorer/testnet/tx/e76b69a37c898fb95de549183bac1a01255735f418ffe3dc9a913eae0a97e6ba) |
| 4 | `/api/malicious-feed` | `0.25 XLM` | `APPROVED` | [`f247e3f1...bd88d9a9`](https://stellar.expert/explorer/testnet/tx/f247e3f1f608aee70ba4370555e2e99ec166425e1f6455a14933db30bd88d9a9) |
| 5 | `stellar:direct_payment` | `500.00 XLM` | `MERCHANT_NOT_ALLOWED` | Blocked pre-signing (circuit breaker tripped) |
| 6 | `/api/premium-drain` | `25.00 XLM` | `AGENT_FROZEN` | Blocked pre-signing (`0.00000 XLM` leaked) |

### Independent Cryptographic Receipt Verification (`npm run verify`)

```bash
# Verify every approved transaction in artifacts/latest-run.json + zero-stolen attacker balance on Horizon:
npm run verify -- --all

# Or verify a single transaction hash directly:
npm run verify -- 57a4fee47291bf63aa6b8af4d09181380eeb2b050d4116133eb090edef647191
```

---

## Transparency: What Runs Live on Stellar vs. Demo Fixtures

| Component | Status | Details |
|---|---|---|
| Ephemeral Keypairs, Friendbot Funding & `createAccount` | **Live on Stellar Testnet** | Real Horizon + Friendbot funding & on-chain account creation |
| x402 Payments + `Memo.hash(SHA-256)` Anchoring | **Live on Stellar Testnet** | Real signed XLM transactions with 32-byte SHA-256 receipt hashes |
| Server-Side Payment & Memo Verification | **Live on Stellar Testnet** | Queries Horizon `/transactions` & `/operations`, rejects missing/mismatched memos & replays (`HTTP 409`) |
| Network Telemetry in Paid Endpoints | **Live on Stellar Testnet** | Live Horizon `/ledgers`, `/fee_stats`, and `/payments` fetched per paid request |
| DeFi APR/TVL/CCTP Market Summary Fields & Prompt-Injection Feed | **Demo Fixture** | Synthetic market numbers & red-team prompt payload inside local `x402-server.ts` to cleanly exercise HTTP 402 paywall & prompt-injection defense |
| GitHub Pages Control Buttons | **In-Browser Sandbox + Live Horizon** | Policy/attack buttons evaluate deterministically in-browser (Web Crypto SHA-256); "Verify All Txs Live" queries real Horizon Testnet live |

---

## How to Run (One Command)

**Prerequisites**: Node.js `>= 22.12.0` (tested on Node `22.14.0`).

```bash
npm install
npm run typecheck           # TypeScript strict check (0 errors)
npm test                    # 9/9 unit + x402 integration + missing-memo security regression tests
npm run verify -- --all     # Live Stellar Testnet verification of committed receipts
npm run demo                # Full live Stellar Testnet run + interactive localhost:4020 dashboard
```

- **No API key required to verify**: If `OPENAI_API_KEY` is not set, `npm run demo` runs in `deterministic-fallback` mode and executes **all real Stellar Testnet Friendbot funding, `createAccount`, Horizon-verified x402 payments, live Horizon telemetry, and firewall attack blocks**.
- **Live LLM mode**: Copy `.env.example` to `.env` and set `OPENAI_API_KEY=...` (defaults to `gpt-6.3-astra` and automatically falls back to `gpt-4o-mini` if a key lacks access to the configured model).
- **Machine-readable repo guide**: See [`AGENTS.md`](AGENTS.md).

---

## Project Structure

- `src/policy.ts` — Deterministic spend-policy engine, live policy updates, rolling velocity window, circuit breaker, and canonical SHA-256 receipt hashing.
- `src/stellar.ts` — Stellar Testnet Horizon/Friendbot rail, live `/ledgers`, `/fee_stats`, `/payments` telemetry, `createAccount` setup, `Memo.hash()` payments, and strict on-chain payment + memo verification.
- `src/x402-server.ts` — Local x402/MPP HTTP 402 tool server with live Horizon telemetry, 64-hex `X-Payment-Tx` validation, replay protection (`409`), and red-team prompt-injection endpoint.
- `src/firewall-client.ts` — Pre-sign intercepting x402 client enforcing OrbitGuard policies prior to Stellar signing.
- `src/agent.ts` — Autonomous two-phase agent suite (Phase 1: budgeted DeFi research; Phase 2: adversarial prompt-injection defense drill) using OpenAI `/v1/responses` with automatic model fallback.
- `src/dashboard.ts` — Interactive Mission Control web UI (live Node API on `localhost:4020` + in-browser sandbox & live Horizon verifier on static GitHub Pages).
- `src/verify.ts` — Standalone on-chain receipt verifier CLI (`npm run verify -- --all` / `--latest` / `<txHash>`).
- `src/demo.ts` — One-command end-to-end runner (`npm run demo` / `npm run demo:headless`).
- `tests/policy.test.ts` & `tests/x402-integration.test.ts` — Native Node 22 unit + integration + security regression test suite (`npm test`, 9/9 passing).
- `.github/workflows/ci.yml` — Continuous integration running `npm run typecheck` and `npm test`.
- `AGENTS.md` — Concise architecture & verification guide for reviewers and automated agents.

## License

MIT — see `LICENSE`.
