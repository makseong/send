import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkOf, MAX_BYTES, newPair, proofOf, pubHash, seal, sealFor, unseal, unsealWith } from '../send-crypto.mjs';

test('gives back exactly the same text', async () => {
  for (const text of ['hunter2', 'пароль: ї€\n🔑', 'a'.repeat(MAX_BYTES)]) {
    const s = await seal(text);
    assert.equal(await unseal(s.secret, s.data), text);
  }
});

test('refuses a text over the limit, counted in bytes', async () => {
  await assert.rejects(seal('я'.repeat(MAX_BYTES / 2 + 1)), /too_long/);
});

test('hides how long a short secret is', async () => {
  assert.equal((await seal('a')).data.length, (await seal('a much longer password')).data.length);
});

test('does not open with another key or after a change', async () => {
  const a = await seal('one');
  const b = await seal('two');
  await assert.rejects(unseal(b.secret, a.data));
  const flipped = a.data.slice(0, 40) + (a.data[40] === 'A' ? 'B' : 'A') + a.data.slice(41);
  await assert.rejects(unseal(a.secret, flipped));
});

test('what the server receives contains neither key nor text', async () => {
  const s = await seal('top secret', { passphrase: 'blue tram' });
  const sent = JSON.stringify({ data: s.data, proofHash: s.proofHash, pass: s.pass, statusHash: s.statusHash });
  for (const x of [s.secret, s.status, 'top secret', 'blue tram', await proofOf(s.secret)]) assert.ok(!sent.includes(x));
});

test('a passphrase is needed, and the check proves it without the server learning it', async () => {
  const s = await seal('behind a word', { passphrase: 'blue tram' });
  const pass = { passphrase: 'blue tram', salt: s.pass.salt };
  assert.equal(await unseal(s.secret, s.data, pass), 'behind a word');
  await assert.rejects(unseal(s.secret, s.data));
  await assert.rejects(unseal(s.secret, s.data, { ...pass, passphrase: 'red tram' }));
  const hash = async (v) => Buffer.from(await crypto.subtle.digest('SHA-256', Buffer.from(v, 'base64url'))).toString('hex');
  assert.equal(await hash(await checkOf(s.secret, 'blue tram', s.pass.salt)), s.pass.hash);
  assert.notEqual(await hash(await checkOf(s.secret, 'red tram', s.pass.salt)), s.pass.hash);
  // the check also needs the link key: the passphrase alone is not enough to try against the stored hash
  assert.notEqual(await hash(await checkOf((await seal('x')).secret, 'blue tram', s.pass.salt)), s.pass.hash);
});

test('the status link proves something different from the reading link', async () => {
  const s = await seal('x');
  assert.notEqual(await proofOf(s.secret), await proofOf(s.status, 'status'));
  assert.notEqual(await proofOf(s.status), await proofOf(s.status, 'status'));
});

test('lets only the one who asked read an answer', async () => {
  const me = await newPair();
  const other = await newPair();
  const data = await sealFor(me.pub, 'root / s3cret');
  assert.equal(await unsealWith(me.priv, me.pub, data), 'root / s3cret');
  await assert.rejects(unsealWith(other.priv, other.pub, data));
  assert.equal(me.pubHash, await pubHash(me.pub));
});
