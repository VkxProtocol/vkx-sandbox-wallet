import test from 'node:test';
import assert from 'node:assert/strict';
import { hexToBytes, bytesToHex } from '@noble/hashes/utils';
import {
  deriveEvmMain,
  deriveEvmMask,
  deriveSolanaMain,
  deriveSolanaMask,
  isValidMnemonic,
  maskIndex,
  mnemonicToSeed,
  newMnemonic,
  normalizeOrigin,
  slip10Ed25519,
  MAX_HD_INDEX,
  parseUnits,
  formatUnits,
  validateBudget,
} from '../src/index.js';

const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

test('normalizeOrigin and maskIndex are deterministic and bounded by BIP-32 limit', () => {
  assert.equal(normalizeOrigin('https://App.Uniswap.org/swap?x=1'), 'app.uniswap.org');
  assert.throws(() => normalizeOrigin('   '));
  const a = maskIndex({ origin: 'golpe.example' });
  assert.equal(a, maskIndex({ origin: 'https://golpe.example/x' }));
  assert.ok(a >= 0 && a <= MAX_HD_INDEX);
  assert.notEqual(a, maskIndex({ origin: 'golpe.example', rotation: 1 }));
});

test('EVM and Solana mask derivations isolate main address and match official SLIP-0010 vectors', () => {
  const seed = mnemonicToSeed(MNEMONIC);
  assert.equal(deriveEvmMain(seed).address, '0x9858EfFD232B4033E47d90003D41EC34EcaEda94');
  const evmMask = deriveEvmMask(seed, { origin: 'a.example' });
  assert.notEqual(evmMask.address, deriveEvmMain(seed).address);
  assert.equal(evmMask.path, `m/44'/60'/1'/0/${evmMask.index}`);

  const s = hexToBytes('000102030405060708090a0b0c0d0e0f');
  const node = slip10Ed25519(s, "m/0'/1'/2'/2'/1000000000'");
  assert.equal(bytesToHex(node.key), '8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793');
  assert.throws(() => slip10Ed25519(new Uint8Array(16), 'm/0'));

  const solMain = deriveSolanaMain(seed);
  const solMask = deriveSolanaMask(seed, { origin: 'a.example' });
  assert.notEqual(solMask.address, solMain.address);
  assert.equal(solMask.path, `m/44'/501'/${solMask.index}'/1'`);
});

test('mnemonic and budget validation preserve precision and reject duplicates', () => {
  const m = newMnemonic();
  assert.equal(m.split(' ').length, 12);
  assert.equal(isValidMnemonic(m), true);
  assert.equal(parseUnits('1.5', 18), 1_500_000_000_000_000_000n);
  assert.equal(formatUnits(1n, 6), '0.000001');
  assert.throws(() => validateBudget({ native: 0n, tokens: [{ id: 'A', amount: 1n }, { id: 'a', amount: 2n }] }));
  assert.throws(() => validateBudget({ native: -1n, tokens: [] }));
});
