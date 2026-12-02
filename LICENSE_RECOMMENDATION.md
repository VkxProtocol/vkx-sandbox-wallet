# IP & Licensing Matrix — VKX Sandbox — Wallet Isolation Protocol

> **Pending Owner Approval:** No open-source license has been applied automatically. The original HackBrasil `Sandbox Wallet` carried a restrictive Evaluation License (`Copyright (c) 2026 VKX Tech`).

## Component-by-Component IP Breakdown

| Asset / Layer | Recommended Option A (OSS Grants) | Alternative Option B (Commercial) | Keep Strictly Proprietary |
| --- | --- | --- | --- |
| **Core Protocol SDK** (`derive.ts`, `budget.ts`, `solanaInspector.ts`, `sessionPolicy.ts`, `signingGate.ts`, `solanaSimulator.ts`, `solanaSession.ts`) | **Apache-2.0** (patent grant + enterprise adoption for wallet SDKs) or **MIT** | Source-Available / Evaluation License (limits third-party reuse; may disqualify OSS-only public-good grants) | VKX internal wallet integration glue & customer telemetry |
| **Interactive Adversarial Demo & Tests** (`server.ts`, `web/`, `tests/`, `examples/`) | **Apache-2.0** (matching SDK for reviewer reproducibility) | Proprietary demo only | Internal QA scripts / real user fixtures (never exported) |
| **CryptoShield Rule Engine & Threat Lists** (`riskAdapter.ts` connects to external/local providers) | Adapter interface only (`RiskIntelligenceProvider`) under **Apache-2.0** | Proprietary adapter | Full `src/security/` scoring weights, private blocklists, DD.xyz API keys |
| **VKX Mobile App & Production Infra** (`src/`, `Backend VPS/`, brand trademarks) | **Not included — 100% Proprietary** | **Not included — 100% Proprietary** | All Expo UI, Pix/Transak/Mira commercial rails, VPS proxies, signing stores |

## Trade-offs: MIT vs Apache-2.0 vs Proprietary
- **Apache-2.0 (Recommended for SDK):** Enables Solana Foundation & Web3 ecosystem wallets to adopt VKX Sandbox safely with an explicit **patent license + retaliation clause** and protects VKX trademarks (no implied brand endorsement).
- **MIT:** Simplest permissive adoption across JS/TS wallets, minimal friction, no explicit patent clause.
- **Proprietary / Source-Available:** Preserves exclusive IP control for commercial B2B licensing, but likely **ineligible** for open-source public-good grants. Dual-licensing (Apache-2.0 core SDK + commercial enterprise support/cloud threat intelligence) is viable cleanly once approved by VKX Technologies.
