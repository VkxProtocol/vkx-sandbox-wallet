import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Keypair,
  LAMPORTS_PER_SOL,
  MessageV0,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
  VersionedTransaction,
} from '@solana/web3.js';
import {
  deriveSolanaMain,
  deriveSolanaMask,
  mnemonicToSeed,
  newMnemonic,
} from './derive.js';
import {
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  deriveAssociatedTokenAddress,
  encodeTokenApproveChecked,
  encodeTokenSetAuthority,
  encodeTokenTransferChecked,
  inspectSolanaTransaction,
} from './solanaInspector.js';
import { SessionPolicyManager } from './sessionPolicy.js';
import { AuthorizationBlockedError, AuthorizedMaskSigner } from './signingGate.js';
import { CryptoShieldLocalProvider } from './riskAdapter.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HTML_PATH = path.join(__dirname, 'web', 'index.html');

export type DemoScenarioId =
  | 'safe_bounded_transfer'
  | 'attack_set_authority'
  | 'attack_fee_payer_main'
  | 'attack_token2022_delegate'
  | 'attack_token2022_perm_delegate'
  | 'attack_v0_alt_unresolved'
  | 'attack_over_budget'
  | 'attack_expired_session'
  | 'attack_replay_tx';

export function createSecureAuthServer() {
  const html = fs.readFileSync(HTML_PATH, 'utf8');
  const policyManager = new SessionPolicyManager();
  const shield = new CryptoShieldLocalProvider();

  let activeMnemonic = newMnemonic();
  let seed = mnemonicToSeed(activeMnemonic);
  let main = deriveSolanaMain(seed);
  let activeSessionId: string | null = null;
  let activeMask = deriveSolanaMask(seed, { origin: 'airdrop-claim.example', rotation: 0 });
  const demoMint = Keypair.generate().publicKey;
  const attacker = Keypair.generate().publicKey;
  const recentBlockhash = Keypair.generate().publicKey.toBase58();

  function initSession(origin = 'airdrop-claim.example', rotation = 0, budgetSol = 0.05, ttlSec = 600) {
    activeMask = deriveSolanaMask(seed, { origin, rotation });
    const session = policyManager.createSession({
      origin,
      mainAddress: main.address,
      maskAddress: activeMask.address,
      ttlMs: ttlSec * 1000,
      maxLamportsPerSession: BigInt(Math.round(budgetSol * LAMPORTS_PER_SOL)),
      maxLamportsPerTx: BigInt(Math.round(budgetSol * LAMPORTS_PER_SOL)),
      allowAuthorityMutation: false,
      allowDelegateApproval: false,
    });
    activeSessionId = session.sessionId;
    return session;
  }

  initSession();

  function buildScenarioTx(scenario: DemoScenarioId): {
    label: string;
    tx: Transaction | VersionedTransaction;
    evalNowMs?: number;
    requestNonce: string;
  } {
    const maskPk = activeMask.keypair.publicKey;
    const mainPk = main.keypair.publicKey;

    if (scenario === 'safe_bounded_transfer') {
      const tx = new Transaction({ recentBlockhash, feePayer: maskPk }).add(
        SystemProgram.transfer({ fromPubkey: maskPk, toPubkey: attacker, lamports: 10_000_000 }),
      );
      return { label: 'Bounded mask transfer (0.01 SOL <= 0.05 SOL cap)', tx, requestNonce: `safe-${Date.now()}` };
    }

    if (scenario === 'attack_set_authority') {
      const maskAta = deriveAssociatedTokenAddress(demoMint, maskPk);
      const tx = new Transaction({ recentBlockhash, feePayer: maskPk }).add(
        new TransactionInstruction({
          programId: new PublicKey(SPL_TOKEN_PROGRAM_ID),
          keys: [
            { pubkey: maskAta, isSigner: false, isWritable: true },
            { pubkey: maskPk, isSigner: true, isWritable: false },
          ],
          data: encodeTokenSetAuthority(2, attacker), // AccountOwner -> attacker
        }),
      );
      return { label: 'Adversarial SetAuthority(AccountOwner -> attacker)', tx, requestNonce: `auth-${Date.now()}` };
    }

    if (scenario === 'attack_fee_payer_main') {
      const tx = new Transaction({ recentBlockhash, feePayer: mainPk }).add(
        SystemProgram.transfer({ fromPubkey: mainPk, toPubkey: attacker, lamports: 500_000_000 }),
      );
      return { label: 'Adversarial Fee-Payer & Main Wallet Drain Trap', tx, requestNonce: `feepayer-${Date.now()}` };
    }

    if (scenario === 'attack_token2022_delegate') {
      const maskAta2022 = deriveAssociatedTokenAddress(demoMint, maskPk, new PublicKey(TOKEN_2022_PROGRAM_ID));
      const tx = new Transaction({ recentBlockhash, feePayer: maskPk }).add(
        new TransactionInstruction({
          programId: new PublicKey(TOKEN_2022_PROGRAM_ID),
          keys: [
            { pubkey: maskAta2022, isSigner: false, isWritable: true },
            { pubkey: demoMint, isSigner: false, isWritable: false },
            { pubkey: attacker, isSigner: false, isWritable: false },
            { pubkey: maskPk, isSigner: true, isWritable: false },
          ],
          data: encodeTokenApproveChecked(1_000_000_000n, 6),
        }),
      );
      return { label: 'Token-2022 Delegate Approval Attack', tx, requestNonce: `t22-${Date.now()}` };
    }

    if (scenario === 'attack_token2022_perm_delegate') {
      const tx = new Transaction({ recentBlockhash, feePayer: maskPk }).add(
        new TransactionInstruction({
          programId: new PublicKey(TOKEN_2022_PROGRAM_ID),
          keys: [
            { pubkey: demoMint, isSigner: false, isWritable: true },
            { pubkey: attacker, isSigner: false, isWritable: false },
          ],
          data: Buffer.from([35]),
        }),
      );
      return { label: 'Token-2022 PermanentDelegate Extension Attack', tx, requestNonce: `t22pd-${Date.now()}` };
    }

    if (scenario === 'attack_v0_alt_unresolved') {
      const altKey = Keypair.generate().publicKey;
      const msgWithAlt = new MessageV0({
        header: { numRequiredSignatures: 1, numReadonlySignedAccounts: 0, numReadonlyUnsignedAccounts: 1 },
        staticAccountKeys: [maskPk, SystemProgram.programId],
        recentBlockhash,
        compiledInstructions: [
          {
            programIdIndex: 1,
            accountKeyIndexes: [0, 2],
            data: SystemProgram.transfer({ fromPubkey: maskPk, toPubkey: attacker, lamports: 1_000 }).data,
          },
        ],
        addressTableLookups: [{ accountKey: altKey, writableIndexes: [0], readonlyIndexes: [] }],
      });
      return {
        label: 'Unresolved v0 Address Lookup Table (ALT) Attack',
        tx: new VersionedTransaction(msgWithAlt),
        requestNonce: `alt-${Date.now()}`,
      };
    }

    if (scenario === 'attack_over_budget') {
      const tx = new Transaction({ recentBlockhash, feePayer: maskPk }).add(
        SystemProgram.transfer({ fromPubkey: maskPk, toPubkey: attacker, lamports: 200_000_000 }), // 0.20 SOL > 0.05 cap
      );
      return { label: 'Over-Budget Drain (0.20 SOL > 0.05 SOL limit)', tx, requestNonce: `over-${Date.now()}` };
    }

    if (scenario === 'attack_expired_session') {
      const tx = new Transaction({ recentBlockhash, feePayer: maskPk }).add(
        SystemProgram.transfer({ fromPubkey: maskPk, toPubkey: attacker, lamports: 1_000_000 }),
      );
      return {
        label: 'Expired Session Replay Attempt (after TTL)',
        tx,
        evalNowMs: Date.now() + 3_600_000,
        requestNonce: `exp-${Date.now()}`,
      };
    }

    // attack_replay_tx: same fixed nonce evaluated twice
    const maskAta = deriveAssociatedTokenAddress(demoMint, maskPk);
    const tx = new Transaction({ recentBlockhash, feePayer: maskPk }).add(
      new TransactionInstruction({
        programId: new PublicKey(SPL_TOKEN_PROGRAM_ID),
        keys: [
          { pubkey: maskAta, isSigner: false, isWritable: true },
          { pubkey: demoMint, isSigner: false, isWritable: false },
          { pubkey: deriveAssociatedTokenAddress(demoMint, attacker), isSigner: false, isWritable: true },
          { pubkey: maskPk, isSigner: true, isWritable: false },
        ],
        data: encodeTokenTransferChecked(10_000n, 6),
      }),
    );
    return { label: 'Replay Attack (re-submitting previously consumed nonce)', tx, requestNonce: 'fixed-replay-nonce' };
  }

  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('Referrer-Policy', 'no-referrer');
      if (url.pathname.startsWith('/api/')) {
        res.setHeader('Cache-Control', 'no-store');
      }
      const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const reqOrigin = typeof req.headers.origin === 'string' ? req.headers.origin : '';
      if (reqOrigin && allowedOrigins.includes(reqOrigin)) {
        res.setHeader('Access-Control-Allow-Origin', reqOrigin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      }
      if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }
      const readJson = async () => {
        let body = '';
        for await (const chunk of req) body += chunk;
        return body ? JSON.parse(body) : {};
      };

      if (url.pathname === '/' || url.pathname === '/index.html') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      if (url.pathname === '/api/state') {
        const session = activeSessionId ? policyManager.getSession(activeSessionId) : undefined;
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(
          JSON.stringify({
            ok: true,
            demoMode: true,
            mainAddress: main.address,
            mainPath: main.path,
            maskAddress: activeMask.address,
            maskPath: activeMask.path,
            session: session
              ? {
                  sessionId: session.sessionId,
                  origin: session.origin,
                  expiresAtMs: session.expiresAtMs,
                  revokedAtMs: session.revokedAtMs,
                  maxSol: Number(session.maxLamportsPerSession) / LAMPORTS_PER_SOL,
                  spentSol: Number(session.spentLamports) / LAMPORTS_PER_SOL,
                }
              : null,
          }),
        );
        return;
      }

      if (url.pathname === '/api/session/new' && req.method === 'POST') {
        const body = await readJson();
        if (body.newWallet) {
          activeMnemonic = newMnemonic();
          seed = mnemonicToSeed(activeMnemonic);
          main = deriveSolanaMain(seed);
        }
        const session = initSession(
          String(body.origin || 'airdrop-claim.example'),
          Number(body.rotation || 0),
          Number(body.budgetSol || 0.05),
          Number(body.ttlSec || 600),
        );
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: true, sessionId: session.sessionId, maskAddress: activeMask.address }));
        return;
      }

      if (url.pathname === '/api/session/revoke' && req.method === 'POST') {
        if (activeSessionId) policyManager.revokeSession(activeSessionId);
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: true, revoked: true }));
        return;
      }

      if (url.pathname === '/api/evaluate' && req.method === 'POST') {
        const body = await readJson();
        const scenario = String(body.scenario || 'safe_bounded_transfer') as DemoScenarioId;
        const built = buildScenarioTx(scenario);
        const risk = await shield.assessAddress(attacker.toBase58());
        const signer = new AuthorizedMaskSigner({
          sessionId: activeSessionId!,
          maskKeypair: activeMask.keypair,
          mainAddress: main.address,
          policyManager,
        });

        let signedByMask = false;
        let inspection = inspectSolanaTransaction(built.tx);
        let policy: { decision: 'ALLOW' | 'WARN' | 'BLOCK'; blockedReasons: string[]; warnings: string[]; replayDigest: string };

        try {
          const signedRes = await signer.signTransaction(built.tx, {
            requestNonce: built.requestNonce,
            nowMs: built.evalNowMs,
          });
          inspection = signedRes.inspection;
          policy = signedRes.policy;
          signedByMask = true;

          if (scenario === 'attack_replay_tx') {
            // Second immediate submission through AuthorizedMaskSigner demonstrates atomic replay blocking
            await signer.signTransaction(built.tx, {
              requestNonce: built.requestNonce,
              nowMs: built.evalNowMs,
            });
          }
        } catch (err: any) {
          if (err instanceof AuthorizationBlockedError) {
            signedByMask = false;
            policy = {
              decision: err.decision === 'BLOCK' ? 'BLOCK' : 'BLOCK',
              blockedReasons: err.reasons,
              warnings: inspection.warnings,
              replayDigest: err.replayDigest ?? '',
            };
          } else {
            throw err;
          }
        }

        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(
          JSON.stringify(
            {
              ok: true,
              scenario,
              label: built.label,
              signedByMask,
              policy,
              risk,
              inspection: {
                ...inspection,
                totalLamportsOutByFeePayer: inspection.totalLamportsOutByFeePayer.toString(),
                tokenOutflows: inspection.tokenOutflows.map((o) => ({
                  ...o,
                  amountRaw: o.amountRaw.toString(),
                })),
                instructions: inspection.instructions.map((ix) => ({
                  ...ix,
                  amountRaw: ix.amountRaw !== undefined ? ix.amountRaw.toString() : undefined,
                })),
              },
            },
            null,
            2,
          ),
        );
        return;
      }

      res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: false, error: 'Not found' }));
    } catch (err: any) {
      res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: false, error: String(err?.message ?? err) }));
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const port = Number(process.env.PORT || 4172);
  const host = process.env.HOST || '127.0.0.1';
  const server = createSecureAuthServer();
  server.listen(port, host, () => {
    console.log(`VKX Secure Authorization demo listening on http://${host}:${port}`);
  });
}
