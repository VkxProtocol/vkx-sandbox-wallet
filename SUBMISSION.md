# Submission Summary — VKX Sandbox — Wallet Isolation Protocol

- **Commercial Name:** VKX Sandbox — Wallet Isolation Protocol (`vkx-secure-authorization`).
- **Category:** Non-custodial wallet & permission isolation infrastructure (Solana-first SDK + adversarial sandbox).
- **Preexisting Foundation:** `hackbrasil/sandbox-wallet` prototype + VKX Wallet `txDecoder.ts` / `txSimulator.ts` / `solanaHandler.ts` patterns.
- **Hardened Security Controls:**
  - Enforcement **inside the signing boundary** (`AuthorizedMaskSigner`) with key isolation from `main` wallet.
  - Fail-closed `v0` Address Lookup Table (ALT) blocking when accounts remain unresolved.
  - Token-2022 extension detection (`PermanentDelegate`, `TransferFee`, `TransferHook`, `ConfidentialTransfer`).
  - Per-mint token caps, native SOL caps, origin mismatch rejection, and atomic reservation against parallel races.
  - Durable `SessionStorageAdapter` persistence for TTL, revocations, budgets, and anti-replay across restarts.
  - SPL + Token-2022 dynamic sweep with delegate revocation, rent reclamation, and structured partial-failure fallback.
- **Important Positioning Note:** Presented honestly as wallet and permission isolation infrastructure that reduces blast radius — never as an absolute guarantee against all off-chain social engineering or audited third-party protocol exploits.
- **Verification:** `npm run typecheck`, `npm test` (15/15 adversarial + core + demo server tests), `npm run build`, and `npm run verify:public` pass locally.
