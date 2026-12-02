import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  Keypair,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
  VersionedTransaction,
  TransactionMessage,
  MessageV0,
} from '@solana/web3.js';
import {
  AuthorizedMaskSigner,
  AuthorizationBlockedError,
  FileSessionStorage,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  SessionPolicyManager,
  SolanaSessionV2,
  deriveAssociatedTokenAddress,
  deriveSolanaMain,
  deriveSolanaMask,
  encodeTokenApproveChecked,
  encodeTokenSetAuthority,
  encodeTokenTransferChecked,
  inspectSolanaTransaction,
  mnemonicToSeed,
  normalizeOrigin,
  simulateSolanaTransaction,
} from '../src/index.js';

const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const seed = mnemonicToSeed(MNEMONIC);
const main = deriveSolanaMain(seed);
const mask = deriveSolanaMask(seed, { origin: 'malicious-airdrop.example' });
const attacker = Keypair.generate().publicKey;
const mint = Keypair.generate().publicKey;
const recentBlockhash = Keypair.generate().publicKey.toBase58();

test('Adversarial: blocks SetAuthority account owner hijack on SPL and Token-2022', () => {
  const mgr = new SessionPolicyManager();
  const s = mgr.createSession({
    origin: 'malicious-airdrop.example',
    mainAddress: main.address,
    maskAddress: mask.address,
    ttlMs: 60_000,
    maxLamportsPerSession: 100_000_000n,
    maxLamportsPerTx: 50_000_000n,
  });

  const maskAta = deriveAssociatedTokenAddress(mint, mask.keypair.publicKey);
  const tx = new Transaction({ recentBlockhash, feePayer: mask.keypair.publicKey }).add(
    new TransactionInstruction({
      programId: new PublicKey(SPL_TOKEN_PROGRAM_ID),
      keys: [
        { pubkey: maskAta, isSigner: false, isWritable: true },
        { pubkey: mask.keypair.publicKey, isSigner: true, isWritable: false },
      ],
      data: encodeTokenSetAuthority(2, attacker),
    }),
  );

  const inspection = inspectSolanaTransaction(tx);
  assert.equal(inspection.hasAuthorityChange, true);
  assert.equal(inspection.instructions[0].authorityType, 'AccountOwner');

  const res = mgr.evaluateTransaction(s.sessionId, inspection);
  assert.equal(res.decision, 'BLOCK');
  assert.ok(res.blockedReasons.some((r) => r.includes('Authority change blocked')));
});

test('Adversarial: blocks feePayer / requiredSigner trap targeting main wallet', () => {
  const mgr = new SessionPolicyManager();
  const s = mgr.createSession({
    origin: 'malicious-airdrop.example',
    mainAddress: main.address,
    maskAddress: mask.address,
    ttlMs: 60_000,
    maxLamportsPerSession: 100_000_000n,
    maxLamportsPerTx: 50_000_000n,
  });

  const tx = new Transaction({ recentBlockhash, feePayer: main.keypair.publicKey }).add(
    SystemProgram.transfer({ fromPubkey: main.keypair.publicKey, toPubkey: attacker, lamports: 10_000_000 }),
  );
  const inspection = inspectSolanaTransaction(tx);
  const res = mgr.evaluateTransaction(s.sessionId, inspection);
  assert.equal(res.decision, 'BLOCK');
  assert.ok(res.blockedReasons.some((r) => r.includes('Main wallet cannot act as transaction feePayer')));
  assert.ok(res.blockedReasons.some((r) => r.includes('Main wallet appears in requiredSigners')));
});

test('Adversarial: distinguishes Token-2022 delegate approval from SPL Token and blocks by default', () => {
  const mgr = new SessionPolicyManager();
  const s = mgr.createSession({
    origin: 'malicious-airdrop.example',
    mainAddress: main.address,
    maskAddress: mask.address,
    ttlMs: 60_000,
    maxLamportsPerSession: 100_000_000n,
    maxLamportsPerTx: 50_000_000n,
  });

  const maskAta2022 = deriveAssociatedTokenAddress(mint, mask.keypair.publicKey, new PublicKey(TOKEN_2022_PROGRAM_ID));
  const msgV0 = new TransactionMessage({
    payerKey: mask.keypair.publicKey,
    recentBlockhash,
    instructions: [
      new TransactionInstruction({
        programId: new PublicKey(TOKEN_2022_PROGRAM_ID),
        keys: [
          { pubkey: maskAta2022, isSigner: false, isWritable: true },
          { pubkey: mint, isSigner: false, isWritable: false },
          { pubkey: attacker, isSigner: false, isWritable: false },
          { pubkey: mask.keypair.publicKey, isSigner: true, isWritable: false },
        ],
        data: encodeTokenApproveChecked(999_999n, 6),
      }),
    ],
  }).compileToV0Message();
  const vtx = new VersionedTransaction(msgV0);

  const inspection = inspectSolanaTransaction(vtx);
  assert.equal(inspection.txVersion, 'v0');
  assert.equal(inspection.usesToken2022, true);
  assert.equal(inspection.usesClassicSplToken, false);
  assert.equal(inspection.hasDelegateApproval, true);

  const res = mgr.evaluateTransaction(s.sessionId, inspection);
  assert.equal(res.decision, 'BLOCK');
  assert.ok(res.blockedReasons.some((r) => r.includes('delegate approval blocked')));
});

test('Adversarial: enforces per-tx cap, TTL expiry, revocation, and anti-replay', () => {
  const mgr = new SessionPolicyManager();
  const now = 1_700_000_000_000;
  const s = mgr.createSession({
    origin: 'dex.example',
    mainAddress: main.address,
    maskAddress: mask.address,
    ttlMs: 30_000,
    maxLamportsPerSession: 40_000_000n,
    maxLamportsPerTx: 25_000_000n,
    nowMs: now,
  });

  const safeTx = new Transaction({ recentBlockhash, feePayer: mask.keypair.publicKey }).add(
    SystemProgram.transfer({ fromPubkey: mask.keypair.publicKey, toPubkey: attacker, lamports: 15_000_000 }),
  );
  const safeIns = inspectSolanaTransaction(safeTx);

  // 1. Valid bounded transfer allowed
  const okRes = mgr.evaluateTransaction(s.sessionId, safeIns, { requestNonce: 'n1', nowMs: now + 1000 });
  assert.equal(okRes.decision, 'ALLOW');

  // 2. Replay of exact same nonce blocked
  const replayRes = mgr.evaluateTransaction(s.sessionId, safeIns, { requestNonce: 'n1', nowMs: now + 2000 });
  assert.equal(replayRes.decision, 'BLOCK');
  assert.ok(replayRes.blockedReasons.some((r) => r.includes('Replay detected')));

  // 3. Expired TTL blocked
  const expRes = mgr.evaluateTransaction(s.sessionId, safeIns, { requestNonce: 'n2', nowMs: now + 31_000 });
  assert.equal(expRes.decision, 'BLOCK');
  assert.ok(expRes.blockedReasons.some((r) => r.includes('expired')));

  // 4. Over per-tx cap blocked
  const bigTx = new Transaction({ recentBlockhash, feePayer: mask.keypair.publicKey }).add(
    SystemProgram.transfer({ fromPubkey: mask.keypair.publicKey, toPubkey: attacker, lamports: 30_000_000 }),
  );
  const bigRes = mgr.evaluateTransaction(s.sessionId, inspectSolanaTransaction(bigTx), { requestNonce: 'n3', nowMs: now + 5000 });
  assert.equal(bigRes.decision, 'BLOCK');

  // 5. Explicit revocation blocks subsequent transactions
  assert.equal(mgr.revokeSession(s.sessionId, now + 6000), true);
  const revRes = mgr.evaluateTransaction(s.sessionId, safeIns, { requestNonce: 'n4', nowMs: now + 7000 });
  assert.equal(revRes.decision, 'BLOCK');
  assert.ok(revRes.blockedReasons.some((r) => r.includes('revoked')));
});

test('SolanaSessionV2 sweep builds revoke + transfer + closeAccount for both SPL and Token-2022', () => {
  const session = new SolanaSessionV2({
    connection: {} as any,
    main: main.keypair,
    mask: mask.keypair,
  });
  const splAta = deriveAssociatedTokenAddress(mint, mask.keypair.publicKey, new PublicKey(SPL_TOKEN_PROGRAM_ID));
  const t22Ata = deriveAssociatedTokenAddress(mint, mask.keypair.publicKey, new PublicKey(TOKEN_2022_PROGRAM_ID));

  const built = session.buildSweepTransaction(
    [
      { ata: splAta, mint, amount: 500_000n, decimals: 6, programId: new PublicKey(SPL_TOKEN_PROGRAM_ID), hasDelegate: true },
      { ata: t22Ata, mint, amount: 0n, decimals: 6, programId: new PublicKey(TOKEN_2022_PROGRAM_ID), hasDelegate: false },
    ],
    20_000_000n,
  );

  assert.equal(built.revokedDelegates, 1);
  assert.equal(built.closedAccounts, 2);
  assert.equal(built.tokensSwept.length, 1);
  assert.equal(built.lamportsSwept, 20_000_000n - 5_000n);
});

test('simulateSolanaTransaction reports unavailable cleanly on RPC failure without throwing', async () => {
  const fakeConn = {
    simulateTransaction: async () => {
      throw new Error('429 Too Many Requests');
    },
  } as any;
  const tx = new Transaction({ recentBlockhash, feePayer: mask.keypair.publicKey }).add(
    SystemProgram.transfer({ fromPubkey: mask.keypair.publicKey, toPubkey: attacker, lamports: 1000 }),
  );
  const report = await simulateSolanaTransaction(fakeConn, tx);
  assert.equal(report.status, 'unavailable');
});

test('Origin isolation: subdomain, trailing dot, lookalike domain, and rotation produce distinct mask keys', () => {
  assert.equal(normalizeOrigin('app.dex.example.'), 'app.dex.example');
  const rootMask = deriveSolanaMask(seed, { origin: 'dex.example', rotation: 0 });
  const subMask = deriveSolanaMask(seed, { origin: 'app.dex.example', rotation: 0 });
  const spoofMask = deriveSolanaMask(seed, { origin: 'dex-example.attacker', rotation: 0 });
  const rotatedMask = deriveSolanaMask(seed, { origin: 'dex.example', rotation: 1 });
  const addresses = new Set([main.address, rootMask.address, subMask.address, spoofMask.address, rotatedMask.address]);
  assert.equal(addresses.size, 5);
});

test('Adversarial: fail-closed rejection on v0 Address Lookup Tables and external unallowlisted programs', () => {
  const mgr = new SessionPolicyManager();
  const s = mgr.createSession({
    origin: 'malicious-airdrop.example',
    mainAddress: main.address,
    maskAddress: mask.address,
    ttlMs: 60_000,
    maxLamportsPerSession: 100_000_000n,
    maxLamportsPerTx: 50_000_000n,
  });

  // Craft v0 transaction with an Address Lookup Table reference
  const altKey = Keypair.generate().publicKey;
  const msgWithAlt = new MessageV0({
    header: { numRequiredSignatures: 1, numReadonlySignedAccounts: 0, numReadonlyUnsignedAccounts: 1 },
    staticAccountKeys: [mask.keypair.publicKey, SystemProgram.programId],
    recentBlockhash,
    compiledInstructions: [
      {
        programIdIndex: 1,
        accountKeyIndexes: [0, 2], // index 2 points into ALT!
        data: SystemProgram.transfer({
          fromPubkey: mask.keypair.publicKey,
          toPubkey: attacker,
          lamports: 1000,
        }).data,
      },
    ],
    addressTableLookups: [{ accountKey: altKey, writableIndexes: [0], readonlyIndexes: [] }],
  });
  const vtxAlt = new VersionedTransaction(msgWithAlt);
  const altInspection = inspectSolanaTransaction(vtxAlt);
  assert.equal(altInspection.hasUnresolvedAddressLookupTable, true);
  assert.deepEqual(altInspection.unresolvedLookupTableAddresses, [altKey.toBase58()]);

  const altDecision = mgr.evaluateTransaction(s.sessionId, altInspection, { requestNonce: 'alt1' });
  assert.equal(altDecision.decision, 'BLOCK');
  assert.ok(altDecision.blockedReasons.some((r) => r.includes('Address Lookup Tables blocked fail-closed')));

  // External unknown CPI target program blocked
  const unknownProgram = Keypair.generate().publicKey;
  const extTx = new Transaction({ recentBlockhash, feePayer: mask.keypair.publicKey }).add(
    new TransactionInstruction({
      programId: unknownProgram,
      keys: [{ pubkey: mask.keypair.publicKey, isSigner: true, isWritable: true }],
      data: Buffer.from([1, 2, 3]),
    }),
  );
  const extIns = inspectSolanaTransaction(extTx);
  assert.equal(extIns.hasUnknownProgram, true);
  const extRes = mgr.evaluateTransaction(s.sessionId, extIns, { requestNonce: 'ext1' });
  assert.equal(extRes.decision, 'BLOCK');
  assert.ok(extRes.blockedReasons.some((r) => r.includes('Disallowed program invocation')));
});

test('Adversarial: detects Token-2022 PermanentDelegate extension and enforces per-mint token caps', () => {
  const mgr = new SessionPolicyManager();
  const allowedMint = Keypair.generate().publicKey;
  const otherMint = Keypair.generate().publicKey;
  const s = mgr.createSession({
    origin: 'malicious-airdrop.example',
    mainAddress: main.address,
    maskAddress: mask.address,
    ttlMs: 60_000,
    maxLamportsPerSession: 100_000_000n,
    maxLamportsPerTx: 50_000_000n,
    maxTokenAmountsByMint: {
      [allowedMint.toBase58()]: 1_000_000n,
    },
  });

  // 1. Token-2022 PermanentDelegate (opcode 35) blocked fail-closed
  const permDelTx = new Transaction({ recentBlockhash, feePayer: mask.keypair.publicKey }).add(
    new TransactionInstruction({
      programId: new PublicKey(TOKEN_2022_PROGRAM_ID),
      keys: [
        { pubkey: allowedMint, isSigner: false, isWritable: true },
        { pubkey: attacker, isSigner: false, isWritable: false },
      ],
      data: Buffer.from([35]),
    }),
  );
  const permIns = inspectSolanaTransaction(permDelTx);
  assert.equal(permIns.hasToken2022PermanentDelegateRisk, true);
  assert.equal(mgr.evaluateTransaction(s.sessionId, permIns, { requestNonce: 'pd1' }).decision, 'BLOCK');

  // 2. Per-mint TransferChecked within cap -> WARN (due to Token-2022 verification advisory), cumulative excess -> BLOCK
  const maskAta22 = deriveAssociatedTokenAddress(allowedMint, mask.keypair.publicKey, new PublicKey(TOKEN_2022_PROGRAM_ID));
  const destAta22 = deriveAssociatedTokenAddress(allowedMint, attacker, new PublicKey(TOKEN_2022_PROGRAM_ID));
  const boundedTokTx = new Transaction({ recentBlockhash, feePayer: mask.keypair.publicKey }).add(
    new TransactionInstruction({
      programId: new PublicKey(TOKEN_2022_PROGRAM_ID),
      keys: [
        { pubkey: maskAta22, isSigner: false, isWritable: true },
        { pubkey: allowedMint, isSigner: false, isWritable: false },
        { pubkey: destAta22, isSigner: false, isWritable: true },
        { pubkey: mask.keypair.publicKey, isSigner: true, isWritable: false },
      ],
      data: encodeTokenTransferChecked(600_000n, 6),
    }),
  );
  const firstTok = mgr.evaluateTransaction(s.sessionId, inspectSolanaTransaction(boundedTokTx), { requestNonce: 't1' });
  assert.equal(firstTok.decision, 'WARN');

  // Second 600_000 exceeds 1_000_000 total cap (1_200_000 > 1_000_000)
  const secondTok = mgr.evaluateTransaction(s.sessionId, inspectSolanaTransaction(boundedTokTx), { requestNonce: 't2' });
  assert.equal(secondTok.decision, 'BLOCK');
  assert.ok(secondTok.blockedReasons.some((r) => r.includes('exceeds session cap')));

  // Non-allowlisted mint blocked
  const otherAta = deriveAssociatedTokenAddress(otherMint, mask.keypair.publicKey, new PublicKey(SPL_TOKEN_PROGRAM_ID));
  const otherTx = new Transaction({ recentBlockhash, feePayer: mask.keypair.publicKey }).add(
    new TransactionInstruction({
      programId: new PublicKey(SPL_TOKEN_PROGRAM_ID),
      keys: [
        { pubkey: otherAta, isSigner: false, isWritable: true },
        { pubkey: otherMint, isSigner: false, isWritable: false },
        { pubkey: attacker, isSigner: false, isWritable: true },
        { pubkey: mask.keypair.publicKey, isSigner: true, isWritable: false },
      ],
      data: encodeTokenTransferChecked(1n, 6),
    }),
  );
  const otherRes = mgr.evaluateTransaction(s.sessionId, inspectSolanaTransaction(otherTx), { requestNonce: 't3' });
  assert.equal(otherRes.decision, 'BLOCK');
  assert.ok(otherRes.blockedReasons.some((r) => r.includes('not allowlisted')));
});

test('Signing gate: AuthorizedMaskSigner enforces policy + simulation in signing path, concurrency atomicity, and durable persistence', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vkx-sandbox-state-'));
  const statePath = path.join(tmpDir, 'sessions.json');
  const storage = new FileSessionStorage(statePath);
  const mgr = new SessionPolicyManager(storage);

  const now = 1_700_000_000_000;
  const s = mgr.createSession({
    origin: 'malicious-airdrop.example',
    mainAddress: main.address,
    maskAddress: mask.address,
    ttlMs: 60_000,
    maxLamportsPerSession: 30_000_000n,
    maxLamportsPerTx: 25_000_000n,
    nowMs: now,
  });

  // Wrong keypair (main wallet!) must be rejected at signer construction
  assert.throws(
    () =>
      new AuthorizedMaskSigner({
        sessionId: s.sessionId,
        maskKeypair: main.keypair,
        mainAddress: main.address,
        policyManager: mgr,
      }),
    /Fatal isolation error/,
  );

  // Simulation-enforcing signer: unavailable RPC rolls back reservation and refuses to sign
  const failingRpcConn = {
    simulateTransaction: async () => ({ value: { err: 'InstructionError' } }),
  } as any;
  const simSigner = new AuthorizedMaskSigner({
    sessionId: s.sessionId,
    maskKeypair: mask.keypair,
    mainAddress: main.address,
    policyManager: mgr,
    connection: failingRpcConn,
    requireSimulation: true,
  });

  const revertTx = new Transaction({ recentBlockhash, feePayer: mask.keypair.publicKey }).add(
    SystemProgram.transfer({ fromPubkey: mask.keypair.publicKey, toPubkey: attacker, lamports: 20_000_000 }),
  );
  await assert.rejects(
    () => simSigner.signTransaction(revertTx, { requestNonce: 'sim-fail-1', requestOrigin: 'malicious-airdrop.example', nowMs: now + 100 }),
    AuthorizationBlockedError,
  );
  // Reservation rolled back -> spentLamports must remain 0n and nonce must NOT be burned
  assert.equal(mgr.getSession(s.sessionId)?.spentLamports, 0n);

  // Healthy signer + concurrent race check (two parallel 20_000_000 txs against 30_000_000 session budget)
  const okRpcConn = {
    simulateTransaction: async () => ({ value: { err: null, unitsConsumed: 450 } }),
  } as any;
  const signer = new AuthorizedMaskSigner({
    sessionId: s.sessionId,
    maskKeypair: mask.keypair,
    mainAddress: main.address,
    policyManager: mgr,
    connection: okRpcConn,
    requireSimulation: true,
  });

  const txA = new Transaction({ recentBlockhash, feePayer: mask.keypair.publicKey }).add(
    SystemProgram.transfer({ fromPubkey: mask.keypair.publicKey, toPubkey: attacker, lamports: 20_000_000 }),
  );
  const txB = new Transaction({ recentBlockhash, feePayer: mask.keypair.publicKey }).add(
    SystemProgram.transfer({ fromPubkey: mask.keypair.publicKey, toPubkey: attacker, lamports: 20_000_000 }),
  );
  const [r1, r2] = await Promise.allSettled([
    signer.signTransaction(txA, { requestNonce: 'c1', requestOrigin: 'malicious-airdrop.example', nowMs: now + 200 }),
    signer.signTransaction(txB, { requestNonce: 'c2', requestOrigin: 'malicious-airdrop.example', nowMs: now + 200 }),
  ]);
  const fulfilled = [r1, r2].filter((r) => r.status === 'fulfilled');
  const rejected = [r1, r2].filter((r) => r.status === 'rejected');
  assert.equal(fulfilled.length, 1);
  assert.equal(rejected.length, 1);

  // Durable persistence across restart: fresh manager restores replay + budget + revocation
  const mgrRestarted = new SessionPolicyManager(new FileSessionStorage(statePath));
  assert.equal(await mgrRestarted.loadFromStorage(), true);
  const replayAfterRestart = mgrRestarted.evaluateTransaction(
    s.sessionId,
    inspectSolanaTransaction(txA),
    { requestNonce: 'c1', requestOrigin: 'malicious-airdrop.example', nowMs: now + 500 },
  );
  assert.equal(replayAfterRestart.decision, 'BLOCK');
  assert.ok(replayAfterRestart.blockedReasons.some((r) => r.includes('Replay detected')));

  await fs.rm(tmpDir, { recursive: true, force: true });
});

test('SolanaSessionV2 sweep fallback reports partialFailures when atomic sweep fails on locked account', async () => {
  let txCount = 0;
  const mockConn = {
    getParsedTokenAccountsByOwner: async (_owner: PublicKey, filter: { programId?: PublicKey }) => {
      if (!filter?.programId?.equals(new PublicKey(TOKEN_2022_PROGRAM_ID))) {
        return { value: [] };
      }
      return {
        value: [
          {
            pubkey: deriveAssociatedTokenAddress(mint, mask.keypair.publicKey, new PublicKey(TOKEN_2022_PROGRAM_ID)),
            account: {
              data: {
                parsed: {
                  info: {
                    mint: mint.toBase58(),
                    tokenAmount: { amount: '100', decimals: 6 },
                    delegate: attacker.toBase58(),
                  },
                },
              },
            },
          },
        ],
      };
    },
    getBalance: async () => 50_000,
    getLatestBlockhash: async () => ({ blockhash: recentBlockhash, lastValidBlockHeight: 100 }),
    sendTransaction: async () => {
      txCount += 1;
      if (txCount === 1) throw new Error('Simulated frozen token account on atomic sweep');
      return `sig-fallback-${txCount}`;
    },
    confirmTransaction: async () => ({ value: { err: null } }),
  } as any;

  const session = new SolanaSessionV2({
    connection: mockConn,
    main: main.keypair,
    mask: mask.keypair,
  });

  const receipt = await session.sweep();
  assert.ok(receipt.partialFailures.length >= 1);
  assert.equal(receipt.partialFailures[0].step, 'atomic_sweep');
  assert.equal(receipt.revokedDelegates, 1);
  assert.ok(receipt.signatures.length >= 1);
});
