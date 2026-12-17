// send.makseong.com encryption. This file runs in your browser exactly as served:
// https://send.makseong.com/send-crypto.mjs. The server never receives a key, a passphrase or the text.
// Source and tests: https://github.com/makseong/send

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });

export const MAX_BYTES = 10 * 1024;
// the stored size is rounded up to this, so it does not give away how long a password is
const BLOCK = 256;
const PBKDF2_ROUNDS = 600_000;
const EC = { name: 'ECDH', namedCurve: 'P-256' };

/** @param {Uint8Array} b */
export function toB64(b) {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** @param {string} s */
export function fromB64(s) {
  return Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
}

/** @param {Uint8Array} b */
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
/** @param {Uint8Array} b */
const sha256Hex = async (b) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', b)));
/** @param {number} n */
const random = (n) => crypto.getRandomValues(new Uint8Array(n));

/** @param {...Uint8Array} parts */
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** @param {Uint8Array} secret @param {string} info @param {Uint8Array} [salt] */
async function derive(secret, info, salt = new Uint8Array(0)) {
  const k = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(`makseong-send/1 ${info}`) }, k, 256));
}

/** @param {string} passphrase @param {Uint8Array} salt */
async function stretch(passphrase, salt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(passphrase.normalize('NFC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ROUNDS }, k, 256));
}

/** @param {string} text */
function pad(text) {
  const t = enc.encode(text);
  if (t.length > MAX_BYTES) throw new Error('too_long');
  const out = new Uint8Array(Math.ceil((t.length + 4) / BLOCK) * BLOCK);
  new DataView(out.buffer).setUint32(0, t.length);
  out.set(t, 4);
  return out;
}

/** @param {Uint8Array} b */
function unpad(b) {
  const n = new DataView(b.buffer, b.byteOffset).getUint32(0);
  if (n > b.length - 4) throw new Error('corrupt');
  return dec.decode(b.subarray(4, 4 + n));
}

/** @param {Uint8Array} key @param {string} text */
async function encrypt(key, text) {
  const iv = random(12);
  const k = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
  return concat(iv, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, pad(text))));
}

/** @param {Uint8Array} key @param {Uint8Array} box */
async function decrypt(key, box) {
  const k = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']);
  return unpad(new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.subarray(0, 12) }, k, box.subarray(12))));
}

// the proof shows the server that the caller holds the whole link: a cut link cannot use the secret up
/** @param {string} secret @param {'proof' | 'status'} [kind] */
export const proofOf = async (secret, kind = 'proof') => toB64(await derive(fromB64(secret), kind));

/** @param {string} secret @param {'proof' | 'status'} [kind] */
const proofHash = async (secret, kind = 'proof') => sha256Hex(fromB64(await proofOf(secret, kind)));

// with a passphrase both the text key and the check depend on the link key, so the server,
// which stores only a hash of the check, cannot try passphrases without the link
/** @param {string} secret @param {{ passphrase: string, salt: string } | undefined} pass */
async function material(secret, pass) {
  const key = fromB64(secret);
  return pass ? concat(key, await stretch(pass.passphrase, fromB64(pass.salt))) : key;
}

/** @param {string} secret @param {string} passphrase @param {string} salt */
export const checkOf = async (secret, passphrase, salt) => toB64(await derive(await material(secret, { passphrase, salt }), 'check'));

/**
 * @param {string} text
 * @param {{ passphrase?: string }} [opts]
 */
export async function seal(text, opts = {}) {
  const secret = toB64(random(32));
  const status = toB64(random(32));
  const pass = opts.passphrase ? { passphrase: opts.passphrase, salt: toB64(random(16)) } : undefined;
  const m = await material(secret, pass);
  return {
    secret,
    data: toB64(await encrypt(await derive(m, 'encrypt'), text)),
    proofHash: await proofHash(secret),
    status,
    statusHash: await proofHash(status, 'status'),
    pass: pass && { salt: pass.salt, hash: await sha256Hex(await derive(m, 'check')) }
  };
}

/** @param {string} secret @param {string} data @param {{ passphrase: string, salt: string }} [pass] */
export const unseal = async (secret, data, pass) => decrypt(await derive(await material(secret, pass), 'encrypt'), fromB64(data));

// a request: the public half goes to the person who answers, the private half stays with the one who asked
export async function newPair() {
  const pair = await crypto.subtle.generateKey(EC, true, ['deriveBits']);
  const jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const pub = toB64(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
  return { priv: /** @type {string} */ (jwk.d), pub, proofHash: await proofHash(/** @type {string} */ (jwk.d)), pubHash: await pubHash(pub) };
}

/** @param {string} pub */
export const pubHash = (pub) => sha256Hex(fromB64(pub));

/** @param {CryptoKey} priv @param {Uint8Array} pub */
async function shared(priv, pub) {
  const p = await crypto.subtle.importKey('raw', pub, EC, false, []);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: p }, priv, 256));
}

/** @param {string} pub @param {string} text */
export async function sealFor(pub, text) {
  const to = fromB64(pub);
  const eph = await crypto.subtle.generateKey(EC, false, ['deriveBits']);
  const ephPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const key = await derive(await shared(eph.privateKey, to), 'answer', concat(ephPub, to));
  return toB64(concat(ephPub, await encrypt(key, text)));
}

/** @param {string} priv @param {string} pub @param {string} data */
export async function unsealWith(priv, pub, data) {
  const own = fromB64(pub);
  const box = fromB64(data);
  const jwk = { kty: 'EC', crv: 'P-256', d: priv, x: toB64(own.subarray(1, 33)), y: toB64(own.subarray(33, 65)), ext: false };
  const k = await crypto.subtle.importKey('jwk', jwk, EC, false, ['deriveBits']);
  const ephPub = box.slice(0, 65);
  return decrypt(await derive(await shared(k, ephPub), 'answer', concat(ephPub, own)), box.slice(65));
}

/** @param {string} text */
export const byteLength = (text) => enc.encode(text).length;
