import { Keypair, LAMPORTS_PER_SOL, SystemProgram, Transaction } from '@solana/web3.js';
import {
  SessionPolicyManager,
  deriveSolanaMain,
  deriveSolanaMask,
  inspectSolanaTransaction,
  mnemonicToSeed,
  newMnemonic,
} from '../src/index.js';

const seed = mnemonicToSeed(newMnemonic());
const main = deriveSolanaMain(seed);
const mask = deriveSolanaMask(seed, { origin: 'example-dapp.sol' });
const mgr = new SessionPolicyManager();

const session = mgr.createSession({
  origin: 'example-dapp.sol',
  mainAddress: main.address,
  maskAddress: mask.address,
  ttlMs: 300_000,
  maxLamportsPerSession: BigInt(0.05 * LAMPORTS_PER_SOL),
  maxLamportsPerTx: BigInt(0.05 * LAMPORTS_PER_SOL),
});

const tx = new Transaction({
  recentBlockhash: Keypair.generate().publicKey.toBase58(),
  feePayer: mask.keypair.publicKey,
}).add(
  SystemProgram.transfer({
    fromPubkey: mask.keypair.publicKey,
    toPubkey: Keypair.generate().publicKey,
    lamports: 10_000_000,
  }),
);

const inspection = inspectSolanaTransaction(tx);
const result = mgr.evaluateTransaction(session.sessionId, inspection, { requestNonce: 'demo-1' });
console.log('Main:', main.address);
console.log('Mask:', mask.address, 'Path:', mask.path);
console.log('Decision:', result.decision);
