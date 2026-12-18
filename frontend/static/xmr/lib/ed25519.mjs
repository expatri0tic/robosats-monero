// Universal Zero-Dependency RFC 8032 Ed25519 (Browser + WebWorker + Node 20/22)
// Uses only BigInt curve arithmetic and standard globalThis.crypto.subtle.digest("SHA-512").

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;

const mod = (n, m = P) => ((n % m) + m) % m;

function modPow(base, exp, m = P) {
  let [res, b, e] = [1n, mod(base, m), exp];
  while (e > 0n) {
    if (e & 1n) res = (res * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return res;
}

const modInv = (a) => modPow(a, P - 2n, P);
const D = mod(-121665n * modInv(121666n));
const I_SQRT = modPow(2n, (P - 1n) / 4n);

function recoverX(y, sign) {
  if (y >= P) return null;
  const y2 = mod(y * y);
  const x2 = mod((y2 - 1n) * modInv(mod(D * y2 + 1n)));
  if (x2 === 0n) return sign ? null : 0n;
  let x = modPow(x2, (P + 3n) / 8n);
  if (mod(x * x - x2) !== 0n) x = mod(x * I_SQRT);
  if (mod(x * x - x2) !== 0n) return null;
  if ((x & 1n) !== BigInt(sign)) x = P - x;
  return x;
}

const GY = mod(4n * modInv(5n));
const GX = recoverX(GY, 0);
const G = [GX, GY, 1n, mod(GX * GY)];

function ptAdd(p, q) {
  const [x1, y1, z1, t1] = p;
  const [x2, y2, z2, t2] = q;
  const a = mod((y1 - x1) * (y2 - x2));
  const b = mod((y1 + x1) * (y2 + x2));
  const c = mod(t1 * 2n * D * t2);
  const d = mod(z1 * 2n * z2);
  const e = mod(b - a);
  const f = mod(d - c);
  const g = mod(d + c);
  const h = mod(b + a);
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

function ptMul(p, scalar) {
  let q = [0n, 1n, 1n, 0n];
  let cur = p;
  let n = scalar;
  while (n > 0n) {
    if (n & 1n) q = ptAdd(q, cur);
    cur = ptAdd(cur, cur);
    n >>= 1n;
  }
  return q;
}

function bytesToBigIntLE(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    v = (v << 8n) | BigInt(bytes[i]);
  }
  return v;
}

function bigIntToBytes32LE(num) {
  const out = new Uint8Array(32);
  let v = num;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function ptEncode(p) {
  const zi = modInv(p[2]);
  const x = mod(p[0] * zi);
  const y = mod(p[1] * zi);
  const b = bigIntToBytes32LE(y);
  b[31] |= Number(x & 1n) << 7;
  return b;
}

function ptDecode(b) {
  if (!(b instanceof Uint8Array) || b.length !== 32) return null;
  const copy = new Uint8Array(b);
  const sign = (copy[31] >> 7) & 1;
  copy[31] &= 0x7f;
  const y = bytesToBigIntLE(copy);
  const x = recoverX(y, sign);
  if (x === null) return null;
  return [x, y, 1n, mod(x * y)];
}

function concatBytes(...arrays) {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

async function sha512(bytes) {
  const buf = await globalThis.crypto.subtle.digest("SHA-512", bytes);
  return new Uint8Array(buf);
}

export async function sha256(bytes) {
  const buf = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  const clean = String(hex || "").trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("INVALID_HEX");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function utf8Bytes(text) {
  return new TextEncoder().encode(String(text));
}

export async function ed25519GetPublicKey(seed32) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== 32) {
    throw new Error("ED25519_SEED_MUST_BE_32_BYTES");
  }
  const h = await sha512(seed32);
  h[0] &= 248;
  h[31] &= 127;
  h[31] |= 64;
  const a = bytesToBigIntLE(h.subarray(0, 32));
  return ptEncode(ptMul(G, a));
}

export async function ed25519Sign(seed32, msgBytes) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== 32) {
    throw new Error("ED25519_SEED_MUST_BE_32_BYTES");
  }
  const h = await sha512(seed32);
  h[0] &= 248;
  h[31] &= 127;
  h[31] |= 64;
  const a = bytesToBigIntLE(h.subarray(0, 32));
  const prefix = h.subarray(32, 64);
  const pub = ptEncode(ptMul(G, a));
  const r = mod(bytesToBigIntLE(await sha512(concatBytes(prefix, msgBytes))), L);
  const R = ptEncode(ptMul(G, r));
  const k = mod(bytesToBigIntLE(await sha512(concatBytes(R, pub, msgBytes))), L);
  const S = mod(r + k * a, L);
  return concatBytes(R, bigIntToBytes32LE(S));
}

export async function ed25519Verify(pub32, msgBytes, sig64) {
  if (!(pub32 instanceof Uint8Array) || pub32.length !== 32) return false;
  if (!(sig64 instanceof Uint8Array) || sig64.length !== 64) return false;
  const A = ptDecode(pub32);
  const R = ptDecode(sig64.subarray(0, 32));
  if (!A || !R) return false;
  const S = bytesToBigIntLE(sig64.subarray(32, 64));
  if (S >= L) return false;
  const k = mod(bytesToBigIntLE(await sha512(concatBytes(sig64.subarray(0, 32), pub32, msgBytes))), L);
  const lhs = ptEncode(ptMul(G, S));
  const rhs = ptEncode(ptAdd(R, ptMul(A, k)));
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= lhs[i] ^ rhs[i];
  return diff === 0;
}

/**
 * Ed25519 Diffie-Hellman: clamp(sha512(seed)[0..32]) * peerPub.
 * Symmetric: both sides derive the same point. Used by room_seal.mjs.
 */
export async function ed25519SharedSecret(seed32, peerPub32) {
  if (!(seed32 instanceof Uint8Array) || seed32.length !== 32) {
    throw new Error("ED25519_SEED_MUST_BE_32_BYTES");
  }
  const peer = ptDecode(peerPub32);
  if (!peer) throw new Error("ED25519_BAD_PEER_POINT");
  const h = await sha512(seed32);
  h[0] &= 248;
  h[31] &= 127;
  h[31] |= 64;
  const a = bytesToBigIntLE(h.subarray(0, 32));
  const shared = ptMul(peer, a);
  // Identity point (X=0) means a low-order peer key: fail closed.
  if (shared[0] === 0n) throw new Error("ED25519_LOW_ORDER_SHARED_POINT");
  return ptEncode(shared);
}
