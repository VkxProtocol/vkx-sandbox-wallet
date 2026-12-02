# Existing Work vs New Development

## Preexisting Work (Recovered from `hackbrasil/sandbox-wallet` & VKX Wallet)
- Deterministic origin-mask derivation (`derive.ts`, `maskIndex`, `slip10Ed25519`) and unit-safe `budget.ts` from `hackbrasil/sandbox-wallet/packages/core`.
- Honest 3-state transaction simulation design (`ok | will_revert | unavailable`) from VKX `src/services/dapp/txSimulator.ts`.
- Solana instruction parsing foundations from VKX `src/core/handlers/solanaHandler.ts`.

## New Engineering in `vkx-secure-authorization`
- `src/solanaInspector.ts`: Full SPL Token & Token-2022 instruction decoder, `SetAuthority`/`Assign`/`ApproveChecked`/`CloseAccount` detection, Legacy & Versioned v0 support, and `feePayer`/`requiredSigners` extraction.
- `src/sessionPolicy.ts`: Session lifecycle manager with TTL expiration, explicit revocation, per-tx/per-session caps, program allowlist, and SHA-256 anti-replay protection.
- `src/solanaSession.ts`: `SolanaSessionV2` supporting dynamic SPL + Token-2022 ATA discovery, delegate revocation, and rent-reclaiming sweep.
- `src/solanaSimulator.ts`: Solana `simulateTransaction` wrapper with timeout and honest failure mapping.
- `src/riskAdapter.ts`: Pluggable `RiskIntelligenceProvider` for CryptoShield + Webacy DD.xyz.
- `src/server.ts` & `src/web/index.html`: Ephemeral-key adversarial sandbox UI (removed hardcoded testnet treasury secrets) + Playwright recording script.
