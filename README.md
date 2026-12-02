# VKX Sandbox — Wallet Isolation Protocol

> Technical package directory: `vkx-secure-authorization` (`@vkx/secure-authorization`).  
> Commercial positioning: **Infrastructure for per-dApp wallet and permission isolation on Solana and EVM** — designed as defense-in-depth to reduce blast radius from malicious dApp approvals, blind signing, and unauthorized authority mutations, **not** as an absolute guarantee against all scams or compromised external protocols.

Evolved from VKX Technologies' HackBrasil 2026 **VKX Sandbox Wallet** prototype into a signing-enforced wallet isolation protocol, SDK, and interactive adversarial testbench.

## Why Solana Needs Different Security Guarantees Than EVM

On EVM chains, scams frequently abuse `ERC-20 approve()` and `Permit` signatures. On Solana, **there is no ERC-20 `approve()` model**:
- Any signed Solana transaction can bundle arbitrary instructions (`SystemProgram.transfer`, `SPL Token Transfer`, `SetAuthority`, `CloseAccount`, `ApproveChecked` delegate authority, or **Token-2022** extensions like `PermanentDelegate`, `TransferFee`, and `TransferHook`).
- Versioned (`v0`) transactions can reference **Address Lookup Tables (ALTs)** that obscure program IDs or target accounts unless resolved.
- A separate `feePayer` vs `signer` mismatch can trick a user's main wallet into sponsoring fees or signing an authority mutation alongside a mask interaction.

**VKX Sandbox — Wallet Isolation Protocol** solves both layers together:
1. **Per-Origin Deterministic Masks (`derive.ts`):** Derives isolated accounts (`m/44'/501'/{index}'/1'` via SLIP-0010 Ed25519; `m/44'/60'/1'/0/{index}` for EVM) from the user's own non-custodial BIP-39 phrase, isolating root domains, subdomains, lookalike domains, and rotations (`rotation`).
2. **Signing-Path Enforcement (`signingGate.ts`):** `AuthorizedMaskSigner` physically holds **only** the isolated mask keypair (never `main`), inspects the transaction, reserves policy budgets and replay digests synchronously, enforces optional pre-sign simulation (`ok | will_revert | unavailable` fail-closed when required), and refuses signature if blocked.
3. **Solana Instruction, v0 ALT & Token-2022 Inspector (`solanaInspector.ts`):** Decodes Legacy and Versioned (`v0`) transactions, flags unresolved ALTs (`hasUnresolvedAddressLookupTable`), separates `SPL Token` vs `Token-2022` (including `PermanentDelegate`, `TransferFee`, `TransferHook` opcodes), detects `SetAuthority` / `Assign` / `Approve` / `CloseAccount`, and extracts per-mint outflows.
4. **Durable Session Policy (`sessionPolicy.ts`):** Enforces session TTL expiration, explicit revocation, per-tx and per-session native SOL caps, per-mint token caps (`maxTokenAmountsByMint`), origin verification, external program allowlisting, and persistent storage across restarts (`FileSessionStorage`).
5. **Pre-Sign Simulator & SPL/Token-2022 Sweep (`solanaSimulator.ts`, `solanaSession.ts`):** Simulates via `simulateTransaction` with honest 3-state reporting and dynamically discovers SPL + Token-2022 ATAs on sweep to revoke delegates, close accounts, reclaim rent, and surface structured `partialFailures` if an individual account fails to close.
6. **CryptoShield & Webacy Risk Adapter (`riskAdapter.ts`):** Pluggable risk intelligence combining local CryptoShield rules with an optional DD.xyz by Webacy adapter (no unconfigured fallback claims).

## Quickstart

```bash
npm ci --ignore-scripts
npm run typecheck
npm test
npm run example
npm run verify:public

# Interactive adversarial sandbox UI
npm run demo:server
```

## Licensing

Core SDK & standalone sandbox testbench licensed under **Apache License, Version 2.0** (`Copyright 2026 VKX Technologies LTDA`). See [`LICENSE`](./LICENSE), [`NOTICE`](./NOTICE), and [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md). VKX Wallet's main application UI and commercial services remain strictly proprietary.
