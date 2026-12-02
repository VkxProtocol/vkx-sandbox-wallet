# Architecture — VKX Secure Authorization

```text
User BIP-39 Mnemonic (Client-Only, Non-Custodial)
  ├── Main Wallet (m/44'/501'/0'/0' | m/44'/60'/0'/0/0)  [Never exposed to dApps]
  └── Origin Mask (m/44'/501'/{index}'/1' | m/44'/60'/1'/0/{index})
         │
         ▼
  SolanaSessionV2.fund(budget) ──▶ Bounded SOL + SPL/Token-2022 Budget
         │
         ▼
  dApp Transaction (Legacy or Versioned v0)
         │
         ├──▶ inspectSolanaTransaction()
         │       ├── feePayer vs requiredSigners check
         │       ├── SPL Token vs Token-2022 distinction
         │       ├── SetAuthority / Assign detection
         │       └── Delegate Approve / CloseAccount / Transfer totals
         │
         ├──▶ SessionPolicyManager.evaluateTransaction()
         │       ├── TTL expiration & explicit revocation
         │       ├── Anti-replay digest tracking
         │       ├── Main-wallet isolation invariants
         │       └── Per-tx & per-session value limits
         │
         ├──▶ simulateSolanaTransaction()  [ok | will_revert | unavailable]
         └──▶ CryptoShield / Webacy RiskAdapter
         │
         ▼
  SolanaSessionV2.sweep()
         └── Discovers all SPL + Token-2022 ATAs -> Revoke -> Transfer -> CloseAccount (reclaim rent) -> Return SOL
```
