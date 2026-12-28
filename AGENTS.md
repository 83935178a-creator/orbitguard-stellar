# AGENTS.md — OrbitGuard Repository Guide

## What This Project Does
OrbitGuard is a deterministic **Spend-Policy Firewall, x402/MPP Micropayment Proxy, and On-Chain Audit Trail** for autonomous AI agents operating on **Stellar Testnet**.

Every paid HTTP 402 tool call is evaluated against merchant allowlists, asset allowlists, per-transaction caps, rolling session budgets, and a velocity circuit breaker **before** the agent's Stellar keypair signs a transaction. Approved payments anchor a canonical SHA-256 receipt hash on Stellar via `Memo.hash(...)`, which the x402 server verifies on Horizon before returning data.

## Quick Verification Commands
```bash
npm install
npm run typecheck             # TypeScript strict check (0 errors)
npm test                      # Unit + x402 integration + security regression tests
npm run verify -- --all       # Live Stellar Testnet Horizon verification of all committed receipts + 0 stolen XLM check
npm run demo                  # Full live Stellar Testnet Friendbot + x402 + Firewall run + localhost:4020 dashboard
npm run demo:headless         # Same live Stellar Testnet run without keeping the HTTP server open
```

## Architecture Map
- `src/policy.ts`: Deterministic spend-policy engine, rolling velocity window, auto-freeze circuit breaker, canonical SHA-256 receipt hashing.
- `src/stellar.ts`: `@stellar/stellar-sdk` Testnet Horizon + Friendbot rail, live `/ledgers`, `/fee_stats`, `/payments` telemetry, `Memo.hash()` payments, strict on-chain payment + memo verification.
- `src/x402-server.ts`: Local HTTP 402 tool server enforcing `X-Payment-Tx` format validation, replay protection (HTTP 409), and Horizon on-chain verification.
- `src/firewall-client.ts`: Pre-sign intercepting x402 client guaranteeing blocked requests never invoke keypair signing.
- `src/agent.ts`: Two-phase autonomous agent runner (live OpenAI `/v1/responses` with automatic model fallback, or deterministic zero-key fallback).
- `src/dashboard.ts`: Interactive Mission Control HTML renderer (works both on `localhost:4020` live backend AND static GitHub Pages with Web Crypto SHA-256 sandbox + live browser-side Horizon verification).
- `src/verify.ts`: Standalone CLI receipt verifier (`--latest`, `--all`, or `<txHash>`).
- `tests/policy.test.ts` & `tests/x402-integration.test.ts`: Automated test suites.

## Transparency: Live Stellar vs. Demo Fixtures
- **Live on Stellar Testnet**: Ephemeral Friendbot account funding, `createAccount` setup, real XLM payments with SHA-256 `Memo.hash`, Horizon on-chain verification (`/transactions`, `/operations`, `/accounts`), and live Horizon telemetry (`/ledgers`, `/fee_stats`, `/payments`) served inside the x402 endpoints.
- **Demo Fixtures**: The local x402 tool server's mock DeFi APR/TVL/CCTP summary numbers (`xlmUsdReference`, `usdcPoolTvlUsd`, `demoMarketMetrics`) and red-team prompt-injection text (`/api/malicious-feed`) are deterministic demo fixtures designed to demonstrate x402 payment gating and prompt-injection defense cleanly.
