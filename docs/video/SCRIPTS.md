# Demo Video Scripts (60s / 120s / 180s) — VKX Secure Authorization

## Reproducible Demo Environment
- Command: `npm run demo:server`
- URL: `http://127.0.0.1:4172`
- Automated capture: `python scripts/record_demo.py`

## Exact Screen Sequence
1. `0:00` — Isolated Main Wallet (`m/44'/501'/0'/0'`) vs Origin Mask (`m/44'/501'/{index}'/1'`) with 0.05 SOL session budget.
2. `0:12` — Run `Safe: Bounded Mask Transfer (0.01 SOL)` -> `ALLOW` verdict with full decoded instruction.
3. `0:24` — Run `Attack 1: SetAuthority AccountOwner Hijack` -> `BLOCK` verdict.
4. `0:35` — Run `Attack 2: Main Wallet Fee-Payer / Signer Drain Trap` -> `BLOCK` verdict.
5. `0:45` — Run `Attack 3: Token-2022 Delegate Approval` & `Attack 6: Replay` -> `BLOCK` verdicts.
6. `0:54` — Click `Revoke Session` and verify even a previously valid transfer is immediately `BLOCK`ed.

## 60-Second Script
### English Narration
- **0:00–0:15:** "In Solana, there is no ERC-20 approve model: a single blind signature can transfer tokens, reassign account authority, or trap your main wallet as fee payer. This is VKX Secure Authorization, evolved from our HackBrasil Sandbox Wallet."
- **0:15–0:30:** "Every dApp receives an isolated SLIP-0010 mask derived from your own non-custodial BIP-39 phrase, bounded by a strict budget and time-to-live. Bounded transfers from the mask are allowed with full instruction transparency."
- **0:30–0:48:** "Watch what happens against adversarial payloads: SetAuthority hijacks, main-wallet fee-payer traps, Token-2022 delegate approvals, over-budget drains, and replay attacks are all decoded and blocked before signing."
- **0:48–1:00:** "And revoking the session invalidates future signatures immediately while sweeping residual SPL, Token-2022, and SOL rent back to your main wallet."

### Narração em Português
- **0:00–0:15:** "Na Solana não existe o modelo de approve do ERC-20: uma única assinatura cega pode transferir tokens, alterar autoridade da conta ou prender sua carteira principal como fee payer. Este é o VKX Secure Authorization."
- **0:15–0:30:** "Cada dApp recebe uma máscara SLIP-0010 isolada, derivada da sua própria frase BIP-39 não custodial, com orçamento e tempo de expiração estritos."
- **0:30–0:48:** "Contra ataques adversariais — troca de autoridade via SetAuthority, armadilha de fee payer na principal, delegate em Token-2022 e replay — tudo é decodificado e bloqueado antes da assinatura."
- **0:48–1:00:** "Ao revogar a sessão, novas assinaturas são bloqueadas na hora e as sobras de SPL, Token-2022 e aluguel de SOL retornam para a carteira principal."

## 120-Second & 180-Second Expansions
- **120s:** Adds walkthrough of SPL Token vs Token-2022 differences and dynamic ATA discovery on `SolanaSessionV2.sweep()`.
- **180s:** Adds threat-model review (`SECURITY.md`), pre-sign simulation states (`ok | will_revert | unavailable`), and optional Webacy DD.xyz risk-intelligence integration.

## Recording Checklist
- [ ] Run `npm test` and `npm run verify:public`
- [ ] Run `python scripts/record_demo.py`
- [ ] Inspect `artifacts/video/vkx-secure-authorization-demo.webm`
