# Demo & Safe Public Deployment Guide — VKX Sandbox — Wallet Isolation Protocol

> **Security Rule:** Never seed this public demo with real VKX mnemonics, real customer keys, production RPC keys, or private backend URLs.

## Local Execution (Offline Sandbox Simulation)
```bash
npm ci --ignore-scripts
npm run typecheck
npm test
npm run demo:server
# Open http://127.0.0.1:4172
```

In the interactive sandbox (`SANDBOX SIMULATION MODE`, ephemeral in-memory keys):
1. Inspect the isolated **Main Wallet** (`m/44'/501'/0'/0'`) vs **Origin Mask** (`m/44'/501'/{index}'/1'`).
2. Run **Bounded Mask Transfer** (`ALLOW`, signed exclusively by the isolated mask via `AuthorizedMaskSigner`).
3. Test all 8 adversarial vectors (`SetAuthority`, Main `feePayer` drain, `Token-2022` Delegate Approval, `Token-2022 PermanentDelegate`, unresolved `v0` ALT, Over-Budget, Expired TTL, Replay Digest) and verify each returns `BLOCK` without invoking mask signature.
4. Click **Revoke Session** and observe immediate fail-closed invalidation.

## Safe Public Hosting (Optional Showcase)
To expose the interactive simulator publicly for grant reviewers without touching VKX production infrastructure:
- Deploy only this standalone directory (`Dockerfile` / Node 20+ static runtime on Railway, Fly.io, or Render free/isolated tier).
- Required environment variables: `HOST=0.0.0.0`, `PORT=4172` (ephemeral in-memory session state only; **never** pass `EXPO_PUBLIC_*`, production RPC tokens, Firebase keys, or internal VPS hosts).
- Keep simulation strictly client/sandbox-scoped (zero mainnet broadcast endpoints enabled by default).
