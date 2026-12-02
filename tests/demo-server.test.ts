import test from 'node:test';
import assert from 'node:assert/strict';
import { createSecureAuthServer } from '../src/server.js';

test('Secure Authorization demo server exposes state, evaluates attacks as BLOCK, and allows bounded transfer', async () => {
  const server = createSecureAuthServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as any;
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    const htmlRes = await fetch(`${base}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /VKX Sandbox/);
    assert.match(html, /VKX Technologies/);

    const safeRes = await fetch(`${base}/api/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: 'safe_bounded_transfer' }),
    });
    const safeJson = await safeRes.json();
    assert.equal(safeJson.policy.decision, 'ALLOW');
    assert.equal(safeJson.signedByMask, true);

    for (const scenario of [
      'attack_set_authority',
      'attack_fee_payer_main',
      'attack_token2022_delegate',
      'attack_token2022_perm_delegate',
      'attack_v0_alt_unresolved',
      'attack_over_budget',
      'attack_expired_session',
      'attack_replay_tx',
    ]) {
      const r = await fetch(`${base}/api/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario }),
      });
      const j = await r.json();
      assert.equal(j.policy.decision, 'BLOCK', `expected ${scenario} to BLOCK`);
      assert.equal(j.signedByMask, false, `expected ${scenario} NOT to sign`);
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
