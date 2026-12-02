# Security Policy & Threat Model — `vkx-secure-authorization`

## Threat Model

| Threat Vector | Mitigation Implemented | Residual / Out-of-Scope Risk |
| --- | --- | --- |
| **Unlimited Approval / Blind-Sign Drain** | Per-origin deterministic mask funded strictly with user-selected budget (`SolanaSessionV2.fund`). | If user's root BIP-39 mnemonic is compromised, all derived masks are compromised. |
| **Main Wallet Dragged as `feePayer` or `signer`** | `SessionPolicyManager` blocks any transaction where `feePayer === mainAddress` or `mainAddress` appears in `requiredSigners`. | Applications must never bypass `SessionPolicyManager` when routing dApp payloads. |
| **Silent Authority Hijack (`SetAuthority` / `Assign`)** | `inspectSolanaTransaction` decodes SPL/Token-2022 `SetAuthority` (opcode 6) and `SystemProgram.Assign` (opcode 1/10) and blocks by default. | Custom third-party CPI programs require explicit allowlisting and simulation review. |
| **Token-2022 Permanent Delegate / Transfer Fee Surprise** | Explicit distinction between `Tokenkeg...` and `TokenzQd...` (`usesToken2022`), blocking delegate approvals unless escalated. | Unknown custom CPI extensions inside opaque programs still require pre-sign simulation. |
| **Replay & Stale Session Reuse** | `SessionPolicyManager` binds `sessionId + blockhash + nonce + programs + outflow` into a SHA-256 replay digest and enforces `expiresAtMs` + `revokedAtMs`. | Clock skew on client devices; critical deployments should validate wall-clock bounds. |
| **Stranded Airdrops / Unclosed ATAs** | `SolanaSessionV2.discoverMaskTokenAccounts()` queries both SPL Token and Token-2022 accounts by owner before sweeping and closing ATAs. | Unrecoverable rent if an attacker closes the ATA before sweep. |

## Non-Custodial Guarantee
- Zero server-side private key storage.
- Zero platform co-signer or hidden master recovery authority.
- Hardcoded testnet treasury keys from the original HackBrasil web demo were **removed**; the sandbox generates fresh ephemeral keys in memory per session.

## Vulnerability Disclosure
Report findings to `security@vkxtech.com.br`.
