# Changelog

## 0.2.0 — 2026-12-01 (Grant Evolution)
- Recovered and migrated deterministic mask derivation & budget validation from `hackbrasil/sandbox-wallet`.
- Removed hardcoded testnet treasury private keys from source code.
- Added `solanaInspector.ts` (Legacy + Versioned v0, SPL Token vs Token-2022, `SetAuthority`, `ApproveChecked`, `CloseAccount`, `feePayer` vs `requiredSigners`).
- Added `sessionPolicy.ts` (TTL expiration, explicit revocation, per-tx/per-session caps, program allowlist, SHA-256 anti-replay).
- Added `solanaSimulator.ts` (3-state pre-sign simulation) and `solanaSession.ts` (`SolanaSessionV2` dynamic SPL + Token-2022 ATA discovery, delegate revoke, rent reclamation).
- Added `riskAdapter.ts` (CryptoShield local provider + optional Webacy DD.xyz adapter).
- Added interactive adversarial sandbox UI (`src/server.ts`, `src/web/index.html`), adversarial test suite, and Playwright demo script.

## 0.1.0 — HackBrasil 2026
- Initial `Sandbox Wallet` prototype (`derive.ts`, `budget.ts`, `EvmSession`, `SolanaSession`).
